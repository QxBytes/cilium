// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package iptables

import (
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/coreos/go-iptables/iptables"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/testutils/netns"
)

func TestL7InterceptionExcludesProxyAndTunnelConnections(t *testing.T) {
	rules := (L7Rules{Address: netip.MustParseAddr("10.0.0.2")}).outputRules()
	require.Equal(t, [][]string{
		{"-m", "mark", "--mark", "0x539/0xfff", "-j", "RETURN"},
		{"-m", "mark", "--mark", "0x111/0xfff", "-j", "RETURN"},
		{"-m", "mark", "--mark", "0x222/0xfff", "-j", "RETURN"},
		{"-m", "mark", "--mark", "0x400/0xfff", "-j", "RETURN"},
		{"!", "-d", "127.0.0.0/8", "!", "-o", "lo", "-p", "tcp",
			"-j", "REDIRECT", "--to-ports", "15002"},
	}, rules)
}

func TestL7InboundOnlyInterceptsDecryptedLoopbackTraffic(t *testing.T) {
	rule := (L7Rules{Address: netip.MustParseAddr("10.0.0.2")}).inboundRule()
	require.Equal(t, []string{
		"-i", "lo", "-d", "10.0.0.2", "-p", "tcp",
		"-m", "mark", "--mark", "0x539/0xfff", "-j", "TPROXY", "--on-port", "15010",
		"--tproxy-mark", "0x539/0xfff",
	}, rule)
}

func TestL7RejectsInvalidWorkloadAddress(t *testing.T) {
	for _, address := range []string{"0.0.0.0", "224.0.0.1", "::"} {
		require.Error(t, (L7Rules{Address: netip.MustParseAddr(address)}).validate())
	}
	require.NoError(t, (L7Rules{Address: netip.MustParseAddr("10.0.0.2")}).validate())
	require.NoError(t, (L7Rules{Address: netip.MustParseAddr("fd00::2")}).validate())
}

func TestPrivilegedL7RulesLifecycle(t *testing.T) {
	testutils.PrivilegedTest(t)
	ns := netns.NewNetNS(t)
	ns.Do(func() error {
		lo, err := safenetlink.LinkByName("lo")
		require.NoError(t, err)
		require.NoError(t, netlink.LinkSetUp(lo))
		require.NoError(t, CreateInPodRules(slog.Default(), true, false))
		rules := L7Rules{Address: netip.MustParseAddr("10.0.0.2")}
		require.NoError(t, rules.Install())
		require.NoError(t, rules.Install())
		ipt, err := iptables.New()
		require.NoError(t, err)
		output, err := ipt.List("nat", "OUTPUT")
		require.NoError(t, err)
		require.Equal(t, "-A OUTPUT -j "+l7OutputChain, output[1])
		require.Equal(t, 1, strings.Count(strings.Join(output, "\n"), "-j "+l7OutputChain))
		prerouting, err := ipt.List("mangle", "PREROUTING")
		require.NoError(t, err)
		require.Equal(t, "-A PREROUTING -j "+InpodPreroutingChain, prerouting[1])
		require.Equal(t, "-A PREROUTING -j "+l7PreroutingChain, prerouting[2])
		require.NoError(t, rules.Remove())
		require.NoError(t, rules.Remove())
		exists, err := ipt.ChainExists("nat", l7OutputChain)
		require.NoError(t, err)
		require.False(t, exists)
		exists, err = ipt.ChainExists("nat", InpodOutputChain)
		require.NoError(t, err)
		require.True(t, exists, "removing HTTP steering must preserve stock ztunnel rules")
		return nil
	})
}
