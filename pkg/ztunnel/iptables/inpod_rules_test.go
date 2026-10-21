// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package iptables

import (
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// fakeChain emulates iptables -C, -A and -I for a single chain.
type fakeChain struct {
	rules    []string
	notFound error
}

func (f *fakeChain) run(args ...string) (string, error) {
	// args: -t <table> <op> <chain> [pos] <spec...>
	op, spec := args[2], args[4:]
	switch op {
	case "-C":
		if slices.Contains(f.rules, strings.Join(spec, " ")) {
			return "", nil
		}
		return "", f.notFound
	case "-A":
		f.rules = append(f.rules, strings.Join(spec, " "))
	case "-I":
		pos, err := strconv.Atoi(spec[0])
		if err != nil || pos < 1 || pos > len(f.rules)+1 {
			return "", fmt.Errorf("invalid insert position %q", spec[0])
		}
		f.rules = slices.Insert(f.rules, pos-1, strings.Join(spec[1:], " "))
	default:
		return "", fmt.Errorf("unexpected operation %q", op)
	}
	return "", nil
}

func TestInstallRuleFirst(t *testing.T) {
	// iptables -C reports a missing rule by exiting with status 1.
	notFound := exec.Command("false").Run()
	require.True(t, isNotFound(notFound))

	f := &fakeChain{rules: []string{"redirect"}, notFound: notFound}
	rm := ruleManager{
		rules:    []rule{{table: "nat", chain: InpodPreroutingChain, parameters: []string{"accept"}, first: true}},
		families: []family{{run: f.run}},
	}
	require.NoError(t, rm.install())
	require.NoError(t, rm.install())
	require.Equal(t, []string{"accept", "redirect"}, f.rules)
}
