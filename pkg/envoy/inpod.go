// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package envoy

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"

	cilium "github.com/cilium/proxy/go/cilium/api"
	envoy_config_core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_config_listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	"google.golang.org/protobuf/proto"

	"github.com/cilium/cilium/pkg/completion"
	"github.com/cilium/cilium/pkg/envoy/xds"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/policy"
)

// InPodListenerSpec identifies the endpoint whose plaintext TCP is intercepted.
// NamespacePath must name the same pinned namespace in the agent and Envoy mounts.
type InPodListenerSpec struct {
	EndpointID    uint16
	NamespacePath string
	Address       netip.Addr
	Identity      identity.NumericIdentity
}

func (s InPodListenerSpec) validate() error {
	if s.EndpointID == 0 || s.Identity == 0 || !s.Address.IsValid() || s.Address.IsUnspecified() {
		return fmt.Errorf("in-pod listener requires an endpoint ID, workload identity and address")
	}
	if !filepath.IsAbs(s.NamespacePath) || filepath.Clean(s.NamespacePath) != s.NamespacePath {
		return fmt.Errorf("in-pod listener requires a clean absolute namespace path")
	}
	return nil
}

type listenerFactory interface {
	getListenerConf(string, policy.L7ParserType, uint16, bool, bool) *envoy_config_listener.Listener
}

func inPodListenerFactory(server XDSServer) (listenerFactory, error) {
	if starter, ok := server.(*onDemandXdsStarter); ok {
		return inPodListenerFactory(starter.XDSServer)
	}
	factory, ok := server.(listenerFactory)
	if !ok {
		return nil, fmt.Errorf("xDS implementation %T does not support in-pod listeners", server)
	}
	return factory, nil
}

func inPodResources(factory listenerFactory, spec InPodListenerSpec) (xds.Resources, error) {
	resources := xds.NewResources()
	if err := spec.validate(); err != nil {
		return resources, err
	}
	for _, direction := range []struct {
		name    string
		ingress bool
		port    uint16
		mark    uint32
	}{
		{"ingress", true, 15010, 0x400},
		{"egress", false, 15002, 0x222},
	} {
		name := fmt.Sprintf("cilium-inpod-%d-%s", spec.EndpointID, direction.name)
		listener := factory.getListenerConf(name, policy.ParserTypeHTTP, direction.port, direction.ingress, false)
		for _, chain := range listener.FilterChains {
			if chain.FilterChainMatch == nil {
				chain.FilterChainMatch = &envoy_config_listener.FilterChainMatch{TransportProtocol: "raw_buffer"}
			}
			chain.FilterChainMatch.ApplicationProtocols = []string{"cilium-inpod-http"}
		}
		tcp := factory.getListenerConf(name, policy.ParserTypeNone, direction.port, direction.ingress, false)
		for _, chain := range tcp.FilterChains {
			chain.FilterChainMatch.ApplicationProtocols = []string{"cilium-inpod-tcp"}
		}
		listener.FilterChains = append(listener.FilterChains, tcp.FilterChains...)
		address := "0.0.0.0"
		if spec.Address.Is6() {
			address = "::"
		}
		listener.Address = &envoy_config_core.Address{
			Address: &envoy_config_core.Address_SocketAddress{
				SocketAddress: &envoy_config_core.SocketAddress{
					Address: address,
					PortSpecifier: &envoy_config_core.SocketAddress_PortValue{
						PortValue: uint32(direction.port),
					},
					NetworkNamespaceFilepath: spec.NamespacePath,
				},
			},
		}
		listener.AdditionalAddresses = nil
		found := false
		for _, filter := range listener.ListenerFilters {
			if filter.Name != "cilium.bpf_metadata" {
				continue
			}
			metadata := &cilium.BpfMetadata{}
			if err := filter.GetTypedConfig().UnmarshalTo(metadata); err != nil {
				return resources, fmt.Errorf("decode in-pod BPF metadata: %w", err)
			}
			metadata.NetworkNamespace = spec.NamespacePath
			metadata.WorkloadIp = spec.Address.String()
			metadata.WorkloadIdentity = uint32(spec.Identity)
			metadata.UpstreamSocketMark = proto.Uint32(direction.mark)
			metadata.ListenerSocketMark = proto.Uint32(0)
			metadata.BpfRoot = ""
			metadata.UseNphds = true
			filter.ConfigType = &envoy_config_listener.ListenerFilter_TypedConfig{
				TypedConfig: ToAny(metadata),
			}
			found = true
		}
		if !found {
			return resources, fmt.Errorf("listener %s has no Cilium metadata filter", name)
		}
		resources.Listeners[name] = listener
	}
	return resources, nil
}

// ConfigureInPodListeners publishes workload-local listeners through the existing
// xDS server. The proxy must implement the matching privileged socket extension.
func ConfigureInPodListeners(ctx context.Context, server XDSServer, spec InPodListenerSpec) (xds.Resources, error) {
	factory, err := inPodListenerFactory(server)
	if err != nil {
		return xds.Resources{}, err
	}
	resources, err := inPodResources(factory, spec)
	if err != nil {
		return resources, err
	}
	wg := completion.NewWaitGroup(ctx)
	if err := server.UpsertEnvoyResources(ctx, resources, wg); err != nil {
		return resources, err
	}
	if err := wg.Wait(); err != nil {
		return resources, fmt.Errorf("in-pod Envoy listener ACK: %w", err)
	}
	return resources, nil
}
