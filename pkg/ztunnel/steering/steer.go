// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package steering

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/hive/cell"
	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/bpf"
	bpfgen "github.com/cilium/cilium/pkg/datapath/bpf"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/datapath/loader"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	ipcachemap "github.com/cilium/cilium/pkg/maps/ipcache"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/ztunnel/config"
)

const steerProgName = "cil_ztunnel_inpod_steer"

// Steerer attaches the steering program (bpf/bpf_ztunnel_inpod.c) to ingress
// of enrolled pods using tcx if enabled and supported, or legacy tc. tcx links
// are pinned per endpoint ID, so they survive agent restarts. A nil Steerer
// means steering is disabled.
type Steerer struct {
	logger *slog.Logger
	dir    string
	tcx    bool

	mu   lock.Mutex
	prog *ciliumebpf.Program
}

type steerParams struct {
	cell.In

	Lifecycle    cell.Lifecycle
	Logger       *slog.Logger
	DaemonConfig *option.DaemonConfig
	Config       config.Config

	// The ipcache map is recreated when its cell starts. Loading after it
	// binds the program to the map the agent keeps updating.
	IPCacheMap *ipcachemap.Map
}

func newSteerer(p steerParams) *Steerer {
	dir := filepath.Join(bpf.CiliumPath(), "ztunnel", "links")
	if !p.Config.EnableZTunnel || !p.Config.EnableL4Policy {
		p.Lifecycle.Append(cell.Hook{
			OnStart: func(cell.HookContext) error {
				// Unpinning detaches tcx links left by a previous agent.
				// Legacy tc filters stay until their pods are deleted.
				if err := os.RemoveAll(dir); err != nil {
					p.Logger.Warn("Failed to remove ztunnel steering links", logfields.Error, err)
				}
				return nil
			},
		})
		return nil
	}

	s := &Steerer{logger: p.Logger, dir: dir, tcx: p.DaemonConfig.EnableTCX}
	p.Lifecycle.Append(cell.Hook{
		OnStart: func(cell.HookContext) error {
			prog, err := loadSteerProg(p.Logger, p.IPCacheMap.Map)
			if err != nil {
				return err
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			s.prog = prog
			s.removeDefunct()
			return nil
		},
		OnStop: func(cell.HookContext) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			// Pinned links keep the program attached.
			err := s.prog.Close()
			s.prog = nil
			return err
		},
	})
	return s
}

func loadSteerProg(logger *slog.Logger, ipc *bpf.Map) (*ciliumebpf.Program, error) {
	if ipc == nil {
		return nil, fmt.Errorf("%s map not available", ipcachemap.Name)
	}

	spec, err := bpfgen.LoadZtunnelInpod()
	if err != nil {
		return nil, fmt.Errorf("loading ztunnel inpod ELF: %w", err)
	}

	ms := spec.Maps[ipcachemap.Name]
	if ms == nil {
		return nil, fmt.Errorf("%s map not found in spec", ipcachemap.Name)
	}
	ms.Flags = ipc.Flags()
	ms.MaxEntries = ipc.MaxEntries()

	coll, commit, err := bpf.LoadCollection(logger, spec, &bpf.CollectionOptions{
		MapReplacements: map[string]*bpf.Map{ipcachemap.Name: ipc},
	})
	if err != nil {
		return nil, fmt.Errorf("loading %s: %w", steerProgName, err)
	}
	defer coll.Close()

	if err := commit(); err != nil {
		return nil, fmt.Errorf("committing bpf pins: %w", err)
	}

	prog := coll.DetachProgram(steerProgName)
	if prog == nil {
		return nil, fmt.Errorf("program %s not found in collection", steerProgName)
	}
	return prog, nil
}

// linkDir mirrors the loader's per-endpoint links directory.
func (s *Steerer) linkDir(epID uint16) string {
	return filepath.Join(s.dir, strconv.Itoa(int(epID)))
}

// Attach attaches the program to ingress of ifName for endpoint epID, or
// updates the existing attachment. It must run in the pod's network namespace.
func (s *Steerer) Attach(epID uint16, ifName string) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.prog == nil {
		return errors.New("ztunnel steering program not loaded")
	}
	dev, err := safenetlink.LinkByName(ifName)
	if err != nil {
		return fmt.Errorf("looking up %s: %w", ifName, err)
	}
	// netkit runs programs at xmit, where bpf_sk_assign is unavailable
	// (https://github.com/cilium/cilium/issues/39892).
	if dev.Type() == "netkit" {
		return fmt.Errorf("attaching %s to %s: netkit is not supported", steerProgName, ifName)
	}

	dir := s.linkDir(epID)
	if err := removeForeign(filepath.Join(dir, steerProgName), dev.Attrs().Index); err != nil {
		return err
	}
	return loader.AttachSKBProgram(s.logger, dev, s.prog, steerProgName, dir, netlink.HANDLE_MIN_INGRESS, s.tcx)
}

// removeForeign removes the tcx link pinned at pin unless it is attached to
// ifindex in the current network namespace, as when an endpoint ID is reused
// while a deleted pod's netns lingers. The loader would update it otherwise.
func removeForeign(pin string, ifindex int) error {
	l, err := link.LoadPinnedLink(pin, nil)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("loading link %s: %w", pin, err)
	}
	defer l.Close()

	attached, err := attachedTo(l, ifindex)
	if err != nil || attached {
		return err
	}
	return remove(l, pin)
}

// remove detaches l and unpins it. The kernel releases an unpinned link only
// after an RCU grace period, so it is detached explicitly first.
func remove(l link.Link, pin string) error {
	if err := l.Detach(); err != nil {
		return fmt.Errorf("detaching link %s: %w", pin, err)
	}
	if err := l.Unpin(); err != nil {
		return fmt.Errorf("unpinning link %s: %w", pin, err)
	}
	return nil
}

// attachedTo reports whether l is attached to tcx ingress of ifindex in the
// current network namespace. Interface indexes repeat across namespaces, so
// link IDs are compared.
func attachedTo(l link.Link, ifindex int) (bool, error) {
	info, err := l.Info()
	if err != nil {
		return false, fmt.Errorf("reading link info: %w", err)
	}
	res, err := link.QueryPrograms(link.QueryOptions{
		Target: ifindex,
		Attach: ciliumebpf.AttachTCXIngress,
	})
	if err != nil {
		return false, fmt.Errorf("querying tcx ingress programs: %w", err)
	}
	for _, p := range res.Programs {
		if id, ok := p.LinkID(); ok && id == info.ID {
			return true, nil
		}
	}
	return false, nil
}

// Unpin detaches the tcx link of endpoint epID. It does not need the pod's
// network namespace, which is often gone on disenrollment.
func (s *Steerer) Unpin(epID uint16) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	dir := s.linkDir(epID)
	pin := filepath.Join(dir, steerProgName)
	l, err := link.LoadPinnedLink(pin, nil)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("loading link %s: %w", pin, err)
	}
	if err == nil {
		defer l.Close()
		if err := remove(l, pin); err != nil {
			return err
		}
	}
	return removeDir(dir)
}

// RemoveFilters deletes legacy tc steering filters from all links. It must
// run in the pod's network namespace.
func RemoveFilters() error {
	links, err := safenetlink.LinkList()
	if err != nil {
		return fmt.Errorf("listing links: %w", err)
	}
	var errs []error
	for _, l := range links {
		filters, err := safenetlink.FilterList(l, netlink.HANDLE_MIN_INGRESS)
		if err != nil {
			errs = append(errs, fmt.Errorf("listing filters on %s: %w", l.Attrs().Name, err))
			continue
		}
		for _, f := range filters {
			if bf, ok := f.(*netlink.BpfFilter); ok && strings.HasPrefix(bf.Name, steerProgName) {
				if err := netlink.FilterDel(f); err != nil {
					errs = append(errs, fmt.Errorf("deleting %s: %w", bf.Name, err))
				}
			}
		}
	}
	return errors.Join(errs...)
}

func removeDir(dir string) error {
	if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing %s: %w", dir, err)
	}
	return nil
}

// removeDefunct unpins tcx links whose device is gone, such as those of pods
// deleted while the agent was down. mu must be held.
func (s *Steerer) removeDefunct() {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.logger.Warn("Failed to list ztunnel steering links", logfields.Error, err)
		}
		return
	}
	for _, e := range entries {
		dir := filepath.Join(s.dir, e.Name())
		if err := removeIfDefunct(dir); err != nil {
			s.logger.Warn("Failed to check ztunnel steering link",
				logfields.Link, dir,
				logfields.Error, err,
			)
		}
	}
}

func removeIfDefunct(dir string) error {
	l, err := link.LoadPinnedLink(filepath.Join(dir, steerProgName), nil)
	if errors.Is(err, os.ErrNotExist) {
		return removeDir(dir)
	}
	if err != nil {
		return err
	}
	defer l.Close()

	info, err := l.Info()
	if err != nil {
		return err
	}
	if tcx := info.TCX(); tcx != nil && tcx.Ifindex != 0 {
		return nil
	}
	if err := l.Unpin(); err != nil {
		return err
	}
	return removeDir(dir)
}
