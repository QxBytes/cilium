// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package envoy

import (
	"net/netip"
	"testing"

	cilium "github.com/cilium/proxy/go/cilium/api"
	envoy_config_listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/policy"
)

type inPodTestFactory struct{}

func (inPodTestFactory) getListenerConf(name string, kind policy.L7ParserType, port uint16, ingress, originalSource bool) *envoy_config_listener.Listener {
	chains := []*envoy_config_listener.FilterChain{
		GetTcpFilterChainProto("test", false, ""),
		GetTcpFilterChainProto("test", true, ""),
	}
	if kind == policy.ParserTypeHTTP {
		chains = []*envoy_config_listener.FilterChain{
			GetHttpFilterChainProto("test", false, ingress, "", xdsServerConfig{}),
			GetHttpFilterChainProto("test", true, ingress, "", xdsServerConfig{}),
		}
	}
	return &envoy_config_listener.Listener{
		Name:         name,
		FilterChains: chains,
		ListenerFilters: []*envoy_config_listener.ListenerFilter{{
			Name: "cilium.bpf_metadata",
			ConfigType: &envoy_config_listener.ListenerFilter_TypedConfig{
				TypedConfig: ToAny(&cilium.BpfMetadata{IsIngress: ingress, ProxyId: uint32(port)}),
			},
		}},
	}
}

func TestInPodListenersPreserveWorkloadContext(t *testing.T) {
	spec := InPodListenerSpec{
		EndpointID: 42, NamespacePath: "/var/run/cilium/netns/cilium-test",
		Address: netip.MustParseAddr("10.0.0.2"), Identity: 12345,
	}
	resources, err := inPodResources(inPodTestFactory{}, spec)
	require.NoError(t, err)
	require.Len(t, resources.Listeners, 2)
	for name, listener := range resources.Listeners {
		require.Len(t, listener.FilterChains, 4)
		for i, chain := range listener.FilterChains {
			protocol := "cilium-inpod-http"
			filter := "envoy.filters.network.http_connection_manager"
			if i >= 2 {
				protocol = "cilium-inpod-tcp"
				filter = "envoy.filters.network.tcp_proxy"
			}
			require.Equal(t, []string{protocol}, chain.FilterChainMatch.ApplicationProtocols)
			require.Equal(t, filter, chain.Filters[1].Name)
			require.Equal(t, []string{"raw_buffer", "tls"}[i%2], chain.FilterChainMatch.TransportProtocol)
		}
		require.Nil(t, listener.Transparent, "IP_TRANSPARENT is supplied by the Cilium socket option")
		require.Equal(t, spec.NamespacePath, listener.Address.GetSocketAddress().NetworkNamespaceFilepath)
		require.Empty(t, listener.AdditionalAddresses)
		for _, filter := range listener.ListenerFilters {
			if filter.Name != "cilium.bpf_metadata" {
				continue
			}
			config := &cilium.BpfMetadata{}
			require.NoError(t, filter.GetTypedConfig().UnmarshalTo(config))
			require.Equal(t, spec.NamespacePath, config.NetworkNamespace)
			require.Equal(t, spec.Address.String(), config.WorkloadIp)
			require.EqualValues(t, spec.Identity, config.WorkloadIdentity)
			require.True(t, config.UseNphds)
			require.Empty(t, config.BpfRoot)
			require.NotNil(t, config.ListenerSocketMark)
			require.Zero(t, *config.ListenerSocketMark)
			if name == "cilium-inpod-42-ingress" {
				require.True(t, config.IsIngress)
				require.EqualValues(t, 0x400, *config.UpstreamSocketMark)
			} else {
				require.False(t, config.IsIngress)
				require.EqualValues(t, 0x222, *config.UpstreamSocketMark)
			}
		}
	}
}

func TestInPodRejectsMissingNamespaceOrIdentity(t *testing.T) {
	_, err := inPodResources(inPodTestFactory{}, InPodListenerSpec{
		EndpointID: 42, NamespacePath: "relative/netns", Address: netip.MustParseAddr("10.0.0.2"), Identity: 12345,
	})
	require.Error(t, err)
	_, err = inPodResources(inPodTestFactory{}, InPodListenerSpec{
		EndpointID: 42, NamespacePath: "/var/run/cilium/netns/test", Address: netip.MustParseAddr("10.0.0.2"),
	})
	require.Error(t, err)
}
