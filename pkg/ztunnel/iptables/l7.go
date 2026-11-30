// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package iptables

import (
	"fmt"
	"net/netip"
	"strconv"

	"github.com/coreos/go-iptables/iptables"
)

const (
	EnvoyOutboundPort = 15002
	EnvoyInboundPort  = 15010
	EnvoyOutboundMark = 0x222
	EnvoyInboundMark  = 0x400

	l7OutputChain     = "CILIUM_L7_OUTPUT"
	l7PreroutingChain = "CILIUM_L7_PREROUTING"
)

// L7Rules describes TCP interception in an already-enrolled workload namespace.
// Connections fail closed until the matching listeners are ready.
type L7Rules struct {
	Address netip.Addr
}

func (r L7Rules) validate() error {
	if !r.Address.IsValid() || r.Address.IsUnspecified() || r.Address.IsMulticast() {
		return fmt.Errorf("invalid workload address %q", r.Address)
	}
	return nil
}

func (r L7Rules) client() (*iptables.IPTables, error) {
	protocol := iptables.ProtocolIPv4
	if r.Address.Is6() {
		protocol = iptables.ProtocolIPv6
	}
	return iptables.NewWithProtocol(protocol)
}

func (r L7Rules) outputRules() [][]string {
	rules := make([][]string, 0, 5)
	for _, mark := range []uint32{InpodMark, InpodTProxyMark, EnvoyOutboundMark, EnvoyInboundMark} {
		rules = append(rules, []string{
			"-m", "mark", "--mark", fmt.Sprintf("0x%x/0x%x", mark, InpodMask), "-j", "RETURN",
		})
	}
	loopback := "127.0.0.0/8"
	if r.Address.Is6() {
		loopback = "::1/128"
	}
	return append(rules, []string{
		"!", "-d", loopback, "!", "-o", "lo",
		"-p", "tcp",
		"-j", "REDIRECT", "--to-ports", strconv.Itoa(EnvoyOutboundPort),
	})
}

func (r L7Rules) inboundRule() []string {
	return []string{
		"-i", "lo", "-d", r.Address.String(), "-p", "tcp",
		"-m", "mark", "--mark", fmt.Sprintf("0x%x/0x%x", InpodMark, InpodMask),
		"-j", "TPROXY", "--on-port", strconv.Itoa(EnvoyInboundPort),
		"--tproxy-mark", fmt.Sprintf("0x%x/0x%x", InpodMark, InpodMask),
	}
}

// Install adds plaintext TCP steering without changing ztunnel's HBONE port.
// It must run inside the workload's network namespace after CreateInPodRules.
func (r L7Rules) Install() error {
	if err := r.validate(); err != nil {
		return err
	}
	ipt, err := r.client()
	if err != nil {
		return err
	}
	for _, chain := range []struct{ table, name string }{
		{"nat", l7OutputChain}, {"mangle", l7PreroutingChain},
	} {
		exists, err := ipt.ChainExists(chain.table, chain.name)
		if err != nil {
			return fmt.Errorf("check policy chain %s: %w", chain.name, err)
		}
		if !exists {
			if err := ipt.NewChain(chain.table, chain.name); err != nil {
				return fmt.Errorf("create policy chain %s: %w", chain.name, err)
			}
		}
	}
	for _, rule := range r.outputRules() {
		if err := ipt.AppendUnique("nat", l7OutputChain, rule...); err != nil {
			return fmt.Errorf("install policy OUTPUT rule: %w", err)
		}
	}
	if err := ipt.AppendUnique("mangle", l7PreroutingChain, r.inboundRule()...); err != nil {
		return fmt.Errorf("install policy inbound TPROXY rule: %w", err)
	}
	// Preserve ztunnel's connmark-save operation before intercepting decrypted traffic.
	if err := ipt.AppendUnique("mangle", "PREROUTING", "-j", l7PreroutingChain); err != nil {
		return fmt.Errorf("attach policy inbound chain: %w", err)
	}
	exists, err := ipt.Exists("nat", "OUTPUT", "-j", l7OutputChain)
	if err != nil {
		return err
	}
	if !exists {
		if err := ipt.Insert("nat", "OUTPUT", 1, "-j", l7OutputChain); err != nil {
			return fmt.Errorf("attach policy outbound chain: %w", err)
		}
	}
	return nil
}

// Remove detaches the interception rules before their listeners are destroyed.
func (r L7Rules) Remove() error {
	if err := r.validate(); err != nil {
		return err
	}
	ipt, err := r.client()
	if err != nil {
		return err
	}
	for _, chain := range []struct{ table, parent, name string }{
		{"nat", "OUTPUT", l7OutputChain}, {"mangle", "PREROUTING", l7PreroutingChain},
	} {
		chainExists, err := ipt.ChainExists(chain.table, chain.name)
		if err != nil {
			return err
		}
		if !chainExists {
			continue
		}
		exists, err := ipt.Exists(chain.table, chain.parent, "-j", chain.name)
		if err != nil {
			return err
		}
		if exists {
			if err := ipt.Delete(chain.table, chain.parent, "-j", chain.name); err != nil {
				return fmt.Errorf("detach policy chain %s: %w", chain.name, err)
			}
		}
		if err := ipt.ClearChain(chain.table, chain.name); err != nil {
			return err
		}
		if err := ipt.DeleteChain(chain.table, chain.name); err != nil {
			return err
		}
	}
	return nil
}
