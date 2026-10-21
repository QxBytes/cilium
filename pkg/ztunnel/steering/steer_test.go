// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package steering

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	ipcachemap "github.com/cilium/cilium/pkg/maps/ipcache"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/testutils/netns"
)

const (
	tcxNext = ^uint32(0) // TCX_NEXT (-1)
	tcxDrop = 2
)

func steerMap(t *testing.T) *ipcachemap.Map {
	ipc := &ipcachemap.Map{Map: bpf.NewMap(ipcachemap.Name, ciliumebpf.LPMTrie, &ipcachemap.Key{},
		&ipcachemap.RemoteEndpointInfo{}, 512000, unix.BPF_F_NO_PREALLOC|unix.BPF_F_RDONLY_PROG)}
	require.NoError(t, ipc.CreateUnpinned())
	t.Cleanup(func() { ipc.Close() })
	for ip, flags := range map[string]ipcachemap.RemoteEndpointInfoFlags{
		"10.0.0.1": ipcachemap.FlagMeshed,
		"10.0.0.2": 0,
		"fd00::1":  ipcachemap.FlagMeshed,
		"fd00::2":  0,
	} {
		addr := netip.MustParseAddr(ip)
		key := ipcachemap.NewKey(netip.PrefixFrom(addr, addr.BitLen()), 0)
		val := ipcachemap.NewValue(1000, netip.Addr{}, 0, flags)
		require.NoError(t, ipc.Update(&key, &val))
	}
	return ipc
}

// frame builds an Ethernet frame with an IP header from src to dst:8080 and a
// TCP header carrying flags; BPF_PROG_TEST_RUN expects L2 input.
func frame(src string, proto uint8, flags uint8, fragOff uint16) []byte {
	var b []byte
	eth := make([]byte, 14)
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4[0:], 40000)
	binary.BigEndian.PutUint16(l4[2:], 8080)
	l4[12] = 5 << 4
	l4[13] = flags

	if ip4 := net.ParseIP(src).To4(); ip4 != nil {
		binary.BigEndian.PutUint16(eth[12:], unix.ETH_P_IP)
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(l4)))
		binary.BigEndian.PutUint16(ip[6:], fragOff)
		ip[8] = 64
		ip[9] = proto
		copy(ip[12:16], ip4)
		copy(ip[16:20], net.ParseIP("10.0.0.9").To4())
		b = append(append(eth, ip...), l4...)
	} else {
		binary.BigEndian.PutUint16(eth[12:], unix.ETH_P_IPV6)
		ip := make([]byte, 40)
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:], uint16(len(l4)))
		ip[6] = proto
		ip[7] = 64
		copy(ip[8:24], net.ParseIP(src).To16())
		copy(ip[24:40], net.ParseIP("fd00::9").To16())
		b = append(append(eth, ip...), l4...)
	}
	return b
}

func TestPrivilegedSteerProg(t *testing.T) {
	testutils.PrivilegedTest(t)

	prog, err := loadSteerProg(hivetest.Logger(t), steerMap(t).Map)
	require.NoError(t, err)
	t.Cleanup(func() { prog.Close() })

	const syn, synAck, ack = 0x02, 0x12, 0x10
	for _, tc := range []struct {
		name  string
		frame []byte
		want  uint32
	}{
		// No socket in this netns, so a steered SYN is dropped.
		{"enrolled v4 syn", frame("10.0.0.1", unix.IPPROTO_TCP, syn, 0), tcxDrop},
		{"enrolled v6 syn", frame("fd00::1", unix.IPPROTO_TCP, syn, 0), tcxDrop},
		{"plain v4 syn", frame("10.0.0.2", unix.IPPROTO_TCP, syn, 0), tcxNext},
		{"plain v6 syn", frame("fd00::2", unix.IPPROTO_TCP, syn, 0), tcxNext},
		{"unknown v4 syn", frame("10.0.0.3", unix.IPPROTO_TCP, syn, 0), tcxNext},
		{"enrolled v4 syn-ack", frame("10.0.0.1", unix.IPPROTO_TCP, synAck, 0), tcxNext},
		{"enrolled v4 ack", frame("10.0.0.1", unix.IPPROTO_TCP, ack, 0), tcxNext},
		{"enrolled v6 ack", frame("fd00::1", unix.IPPROTO_TCP, ack, 0), tcxNext},
		{"enrolled v4 udp", frame("10.0.0.1", unix.IPPROTO_UDP, syn, 0), tcxNext},
		{"enrolled v4 fragment", frame("10.0.0.1", unix.IPPROTO_TCP, syn, 1), tcxNext},
	} {
		ret, err := prog.Run(&ciliumebpf.RunOptions{Data: tc.frame})
		require.NoError(t, err, tc.name)
		require.Equal(t, tc.want, ret, tc.name)
	}
}

// TestPrivilegedSteerer connects from a peer over a veth pair to a pod netns
// listening on the app port 8080 and on 15008 (ztunnel).
func TestPrivilegedSteerer(t *testing.T) {
	testutils.PrivilegedTest(t)

	for _, tcx := range []bool{true, false} {
		t.Run(fmt.Sprintf("tcx=%t", tcx), func(t *testing.T) { testSteerer(t, tcx) })
	}
}

func testSteerer(t *testing.T, tcx bool) {
	ipc := steerMap(t)
	prog, err := loadSteerProg(hivetest.Logger(t), ipc.Map)
	require.NoError(t, err)
	t.Cleanup(func() { prog.Close() })
	s := &Steerer{logger: hivetest.Logger(t), dir: filepath.Join(testutils.TempBPFFS(t), "links"), tcx: tcx, prog: prog}

	// The peer side lives in a netns too, keeping the test process netns clean.
	peer, pod := netns.NewNetNS(t), netns.NewNetNS(t)
	var ifindex int
	require.NoError(t, peer.Do(func() error {
		veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "peer0"}, PeerName: "eth0"}
		require.NoError(t, netlink.LinkAdd(veth))
		eth0, err := safenetlink.LinkByName("eth0")
		require.NoError(t, err)
		require.NoError(t, netlink.LinkSetNsFd(eth0, pod.FD()))
		return setup("peer0", "10.0.0.1/24")
	}))

	var app, ztunnel net.Listener
	require.NoError(t, pod.Do(func() error {
		require.NoError(t, setup("eth0", "10.0.0.9/24"))
		eth0, err := safenetlink.LinkByName("eth0")
		require.NoError(t, err)
		ifindex = eth0.Attrs().Index
		app, err = net.Listen("tcp4", ":8080")
		require.NoError(t, err)
		ztunnel, err = net.Listen("tcp", ":15008")
		require.NoError(t, err)
		return nil
	}))
	t.Cleanup(func() { app.Close(); ztunnel.Close() })

	type accept struct {
		ln    net.Listener
		local string
	}
	accepted := make(chan accept, 2)
	for _, ln := range []net.Listener{app, ztunnel} {
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				accepted <- accept{ln, c.LocalAddr().String()}
				c.Close()
			}
		}()
	}

	// dial connects from the peer and returns the listener that accepted.
	dial := func() net.Listener {
		t.Helper()
		require.NoError(t, peer.Do(func() error {
			c, err := net.DialTimeout("tcp4", "10.0.0.9:8080", 5*time.Second)
			if err == nil {
				c.Close()
			}
			return err
		}))
		select {
		case a := <-accepted:
			// The accepted socket keeps the port the peer dialed.
			require.Equal(t, "10.0.0.9:8080", a.local)
			return a.ln
		case <-time.After(5 * time.Second):
			t.Fatal("no connection accepted")
			return nil
		}
	}

	// attached returns the tcx links or legacy tc filters on eth0 ingress.
	attached := func() []string {
		t.Helper()
		var got []string
		require.NoError(t, pod.Do(func() error {
			res, err := link.QueryPrograms(link.QueryOptions{Target: ifindex, Attach: ciliumebpf.AttachTCXIngress})
			require.NoError(t, err)
			for _, p := range res.Programs {
				id, _ := p.LinkID()
				got = append(got, fmt.Sprintf("tcx/%d", id))
			}
			eth0, err := safenetlink.LinkByName("eth0")
			require.NoError(t, err)
			filters, err := safenetlink.FilterList(eth0, netlink.HANDLE_MIN_INGRESS)
			require.NoError(t, err)
			for _, f := range filters {
				if bf, ok := f.(*netlink.BpfFilter); ok {
					got = append(got, fmt.Sprintf("tc/%s/%d", bf.Name, bf.Priority))
				}
			}
			return nil
		}))
		return got
	}

	require.Equal(t, app, dial(), "not attached")

	require.NoError(t, pod.Do(func() error { return s.Attach(7, "eth0") }))
	got := attached()
	require.Len(t, got, 1)
	if tcx {
		require.Contains(t, got[0], "tcx/")
	} else {
		require.Equal(t, "tc/cil_ztunnel_inpod_steer-eth0/1", got[0])
	}
	require.Equal(t, ztunnel, dial(), "enrolled peer")

	// Re-attaching, as after an agent restart, updates the same attachment.
	before := attached()
	require.NoError(t, pod.Do(func() error { return s.Attach(7, "eth0") }))
	require.Equal(t, before, attached())

	setMeshed := func(flags ipcachemap.RemoteEndpointInfoFlags) {
		key := ipcachemap.NewKey(netip.MustParsePrefix("10.0.0.1/32"), 0)
		val := ipcachemap.NewValue(1000, netip.Addr{}, 0, flags)
		require.NoError(t, ipc.Update(&key, &val))
	}
	setMeshed(0)
	require.Equal(t, app, dial(), "peer not enrolled")
	setMeshed(ipcachemap.FlagMeshed)

	if tcx {
		// A link pinned for the endpoint ID but attached to another device, as
		// when an ID is reused while a deleted pod's netns lingers, is replaced.
		require.NoError(t, pod.Do(func() error {
			require.NoError(t, netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth1"}}))
			return s.Attach(7, "eth1")
		}))
		require.Empty(t, attached())
		require.NoError(t, pod.Do(func() error { return s.Attach(7, "eth0") }))
		require.Len(t, attached(), 1)
		require.Equal(t, ztunnel, dial(), "re-attached")
	}

	// Unpin only removes tcx links; RemoveFilters removes legacy tc filters.
	require.NoError(t, s.Unpin(7))
	if tcx {
		require.Empty(t, attached())
	} else {
		require.Len(t, attached(), 1)
	}
	require.NoError(t, pod.Do(RemoveFilters))
	require.Empty(t, attached())
	require.NoError(t, pod.Do(RemoveFilters), "idempotent")
	require.Equal(t, app, dial(), "detached")
	_, err = os.Stat(s.linkDir(7))
	require.ErrorIs(t, err, os.ErrNotExist)

	if tcx {
		// Links of deleted devices are removed on start.
		require.NoError(t, pod.Do(func() error { return s.Attach(9, "eth0") }))
		require.NoError(t, pod.Do(func() error {
			eth0, err := safenetlink.LinkByName("eth0")
			require.NoError(t, err)
			return netlink.LinkDel(eth0)
		}))
		s.removeDefunct()
		_, err = os.Stat(s.linkDir(9))
		require.ErrorIs(t, err, os.ErrNotExist)
	}
}

// TestPrivilegedRemoveFilters checks that only steering filters are removed,
// from every link.
func TestPrivilegedRemoveFilters(t *testing.T) {
	testutils.PrivilegedTest(t)

	prog, err := ciliumebpf.NewProgram(&ciliumebpf.ProgramSpec{
		Type:         ciliumebpf.SchedCLS,
		License:      "Apache-2.0",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
	})
	require.NoError(t, err)
	t.Cleanup(func() { prog.Close() })

	filters := func(l netlink.Link) (names []string) {
		t.Helper()
		fs, err := safenetlink.FilterList(l, netlink.HANDLE_MIN_INGRESS)
		require.NoError(t, err)
		for _, f := range fs {
			names = append(names, f.(*netlink.BpfFilter).Name)
		}
		return names
	}

	require.NoError(t, netns.NewNetNS(t).Do(func() error {
		var links []netlink.Link
		for _, ifName := range []string{"eth0", "eth1"} {
			require.NoError(t, netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: ifName}}))
			l, err := safenetlink.LinkByName(ifName)
			require.NoError(t, err)
			require.NoError(t, netlink.QdiscAdd(&netlink.GenericQdisc{
				QdiscAttrs: netlink.QdiscAttrs{LinkIndex: l.Attrs().Index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT},
				QdiscType:  "clsact",
			}))
			for i, name := range []string{steerProgName + "-" + ifName, "other"} {
				require.NoError(t, netlink.FilterAdd(&netlink.BpfFilter{
					FilterAttrs: netlink.FilterAttrs{
						LinkIndex: l.Attrs().Index,
						Parent:    netlink.HANDLE_MIN_INGRESS,
						Handle:    1,
						Protocol:  unix.ETH_P_ALL,
						Priority:  uint16(i + 1),
					},
					Fd:           prog.FD(),
					Name:         name,
					DirectAction: true,
				}))
			}
			require.Len(t, filters(l), 2)
			links = append(links, l)
		}

		require.NoError(t, RemoveFilters())
		require.NoError(t, RemoveFilters(), "idempotent")
		for _, l := range links {
			require.Equal(t, []string{"other"}, filters(l), l.Attrs().Name)
		}
		return nil
	}))
}

func setup(ifName, cidr string) error {
	l, err := safenetlink.LinkByName(ifName)
	if err != nil {
		return err
	}
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		return err
	}
	if err := netlink.AddrAdd(l, addr); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return err
	}
	lo, err := safenetlink.LinkByName("lo")
	if err != nil {
		return err
	}
	return netlink.LinkSetUp(lo)
}
