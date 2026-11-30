// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package zds

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/hive/hivetest"
	envoy_config_listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/completion"
	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/envoy/xds"
)

type l7CleanupXDSServer struct {
	xds.XDSServer
	deleted xds.Resources
	err     error
}

func (s *l7CleanupXDSServer) DeleteEnvoyResources(_ context.Context, resources xds.Resources, _ *completion.WaitGroup) error {
	s.deleted = resources
	return s.err
}

func seedL7Cleanup(t *testing.T, server *Server, ep *endpoint.Endpoint) (*l7Endpoint, *l7CleanupXDSServer) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	state := &l7Endpoint{cancel: cancel, done: make(chan struct{}), resources: xds.NewResources()}
	state.resources.Listeners["test-ingress"] = &envoy_config_listener.Listener{Name: "test-ingress"}
	state.resources.Listeners["test-egress"] = &envoy_config_listener.Listener{Name: "test-egress"}
	go func() {
		<-ctx.Done()
		close(state.done)
	}()
	t.Cleanup(func() {
		cancel()
		<-state.done
	})
	proxy := &l7CleanupXDSServer{}
	server.l7Policy = true
	server.envoyXDS = proxy
	server.l7 = map[uint16]*l7Endpoint{ep.GetID16(): state}
	return state, proxy
}

func TestL7CleanupMissingNetns(t *testing.T) {
	server := &Server{logger: hivetest.Logger(t)}
	ep := &endpoint.Endpoint{ID: 42}
	ep.SetContainerNetnsPath(filepath.Join(t.TempDir(), "missing"))
	state, proxy := seedL7Cleanup(t, server, ep)

	require.NoError(t, server.removeInPodRules(ep))
	select {
	case <-state.done:
	default:
		t.Fatal("L7 worker is still running")
	}
	require.Equal(t, state.resources, proxy.deleted)
	require.Empty(t, server.l7)
}

func TestL7CleanupPreservesStateOnNetnsOpenError(t *testing.T) {
	server := &Server{logger: hivetest.Logger(t)}
	ep := &endpoint.Endpoint{ID: 42}
	parent := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(parent, nil, 0o600))
	ep.SetContainerNetnsPath(filepath.Join(parent, "netns"))
	state, proxy := seedL7Cleanup(t, server, ep)

	err := server.removeInPodRules(ep)
	require.Error(t, err)
	require.NotErrorIs(t, err, os.ErrNotExist)
	select {
	case <-state.done:
		t.Fatal("L7 worker stopped despite an unresolved namespace error")
	default:
	}
	require.Empty(t, proxy.deleted.Listeners)
	require.Same(t, state, server.l7[ep.GetID16()])
}

func TestL7CleanupRetriesListenerDeletion(t *testing.T) {
	server := &Server{logger: hivetest.Logger(t)}
	ep := &endpoint.Endpoint{ID: 42}
	ep.SetContainerNetnsPath(filepath.Join(t.TempDir(), "missing"))
	state, proxy := seedL7Cleanup(t, server, ep)
	proxy.err = errors.New("listener deletion failed")

	require.ErrorIs(t, server.removeInPodRules(ep), proxy.err)
	require.Same(t, state, server.l7[ep.GetID16()])

	proxy.err = nil
	require.NoError(t, server.removeInPodRules(ep))
	require.Equal(t, state.resources, proxy.deleted)
	require.Empty(t, server.l7)
}

func TestPrivilegedZDSL7SnapshotCleansMissingNetns(t *testing.T) {
	server := setupZDSTestSuite(t)
	ep := &endpoint.Endpoint{ID: 42}
	ep.SetContainerNetnsPath(filepath.Join(t.TempDir(), "missing"))
	server.SeedInitialSnapshot(ep)
	state, proxy := seedL7Cleanup(t, server, ep)

	conn, clientZC := dialZDSClient(t)
	defer conn.Close()
	sendHello(t, conn)
	expectSnapshotAndAck(t, clientZC, conn, "")

	server.endpointCacheMutex.Lock()
	_, exists := server.endpointCache[ep.GetID16()]
	server.endpointCacheMutex.Unlock()
	require.False(t, exists)
	require.Empty(t, server.l7)
	require.Equal(t, state.resources, proxy.deleted)
}
