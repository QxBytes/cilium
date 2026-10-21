// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package steering marks ztunnel-enrolled pods in the ipcache and attaches
// the tc program that steers HBONE connections from enrolled peers to
// ztunnel's inbound listener in enrolled pods.
package steering

import (
	"context"
	"log/slog"
	"maps"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"

	"github.com/cilium/cilium/pkg/ipcache"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/ztunnel/config"
	"github.com/cilium/cilium/pkg/ztunnel/table"
)

var Cell = cell.Module(
	"ztunnel-steering",
	"Marks ztunnel-enrolled pods in the ipcache for L4 policy steering",
	cell.Provide(newSteerer),
	cell.Invoke(registerMeshedNamespaces),
)

type params struct {
	cell.In

	JobGroup job.Group
	Logger   *slog.Logger
	DB       *statedb.DB
	Table    statedb.RWTable[*table.EnrolledNamespace]
	IPCache  *ipcache.IPCache
	Config   config.Config
}

func registerMeshedNamespaces(p params) {
	if !p.Config.EnableZTunnel || !p.Config.EnableL4Policy {
		return
	}
	p.JobGroup.Add(job.OneShot("ztunnel-meshed-namespaces", func(ctx context.Context, _ cell.Health) error {
		_, initialized := p.Table.Initialized(p.DB.ReadTxn())
		select {
		case <-initialized:
		case <-ctx.Done():
			return nil
		}
		var cur map[string]struct{}
		for {
			nss, watch := p.Table.AllWatch(p.DB.ReadTxn())
			meshed := map[string]struct{}{}
			for ns := range nss {
				meshed[ns.Name] = struct{}{}
			}
			// Status updates by the enrollment reconciler also close watch.
			if cur == nil || !maps.Equal(cur, meshed) {
				p.IPCache.SetMeshedNamespaces(meshed)
				p.Logger.Info("Updated ztunnel meshed namespaces", logfields.Count, len(meshed))
				cur = meshed
			}

			select {
			case <-watch:
			case <-ctx.Done():
				return nil
			}
		}
	}))
}
