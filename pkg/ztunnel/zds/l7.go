// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package zds

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/envoy"
	"github.com/cilium/cilium/pkg/envoy/xds"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/netns"
	"github.com/cilium/cilium/pkg/ztunnel/iptables"
)

type l7Endpoint struct {
	cancel    context.CancelFunc
	done      chan struct{}
	rules     iptables.L7Rules
	resources xds.Resources
	spec      envoy.InPodListenerSpec
}

func (s *Server) startL7(ep *endpoint.Endpoint, ns *netns.NetNS) error {
	if !s.l7Policy {
		return nil
	}
	if s.envoyXDS == nil {
		return fmt.Errorf("TCP policy interception requested but Envoy xDS is unavailable")
	}
	s.l7Mutex.Lock()
	defer s.l7Mutex.Unlock()
	if _, exists := s.l7[ep.GetID16()]; exists {
		return nil
	}
	address := ep.GetIPv4Address()
	if address != "" && ep.GetIPv6Address() != "" {
		return fmt.Errorf("experimental in-pod TCP interception does not yet support dual-stack endpoints")
	}
	if address == "" {
		address = ep.GetIPv6Address()
	}
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return fmt.Errorf("TCP workload address: %w", err)
	}
	ctx, cancel := context.WithCancel(s.l7Context)
	state := &l7Endpoint{
		cancel: cancel,
		done:   make(chan struct{}),
		rules:  iptables.L7Rules{Address: ip},
	}
	// Install first: until listeners are ready these connections fail instead of
	// bypassing HTTP inspection during asynchronous identity allocation.
	if err := ns.Do(state.rules.Install); err != nil {
		cancel()
		return err
	}
	s.l7[ep.GetID16()] = state
	s.l7Workers.Add(1)
	go func() {
		defer s.l7Workers.Done()
		defer close(state.done)
		for {
			identity, err := ep.GetSecurityIdentity()
			if err == nil && identity == nil {
				err = fmt.Errorf("workload identity is not yet allocated")
			}
			if err == nil {
				spec := envoy.InPodListenerSpec{
					EndpointID: ep.GetID16(), NamespacePath: ep.GetContainerNetnsPath(),
					Address: ip, Identity: identity.ID,
				}
				if spec != state.spec {
					updateCtx, done := context.WithTimeout(ctx, 30*time.Second)
					state.resources, err = envoy.ConfigureInPodListeners(updateCtx, s.envoyXDS, spec)
					done()
					if err == nil {
						state.spec = spec
						s.logger.Info("Workload policy listeners acknowledged",
							logfields.EndpointID, ep.GetID16(), logfields.IPAddr, ip.String())
					}
				}
			}
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				s.logger.Error("Workload policy interception is not ready",
					logfields.EndpointID, ep.GetID16(), logfields.Error, err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}()
	return nil
}

// A nil namespace means it has already disappeared; agent and Envoy state still need cleanup.
func (s *Server) stopL7(ep *endpoint.Endpoint, ns *netns.NetNS) error {
	if !s.l7Policy {
		return nil
	}
	s.l7Mutex.Lock()
	defer s.l7Mutex.Unlock()
	state := s.l7[ep.GetID16()]
	if state == nil {
		return nil
	}
	state.cancel()
	<-state.done
	if ns != nil {
		if err := ns.Do(state.rules.Remove); err != nil {
			return err
		}
	}
	if len(state.resources.Listeners) != 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := s.envoyXDS.DeleteEnvoyResources(ctx, state.resources, nil); err != nil {
			return fmt.Errorf("remove workload policy listeners: %w", err)
		}
	}
	delete(s.l7, ep.GetID16())
	return nil
}
