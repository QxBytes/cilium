// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package config

import (
	"fmt"

	"github.com/spf13/pflag"
)

var DefaultConfig = Config{
	EnableZTunnel:                  false,
	EnableL4Policy:                 false,
	EndpointEventChannelBufferSize: 1,
}

// Config is a shared config for all ZTunnel module's cells.
// Note: The operator reads EnableZTunnel directly from the ConfigMap,
// while the agent uses this Config struct for dependency injection.
type Config struct {
	EnableZTunnel                  bool
	EnableL4Policy                 bool `mapstructure:"enable-ztunnel-l4-policy"`
	EndpointEventChannelBufferSize int  `mapstructure:"ztunnel-endpoint-event-channel-buffer-size"`
}

func (c Config) Flags(flags *pflag.FlagSet) {
	flags.Bool("enable-ztunnel", false, "Use zTunnel as Cilium's encryption infrastructure")
	flags.Bool("enable-ztunnel-l4-policy", false, "Enforce L4 network policy on zTunnel HBONE traffic. Requires zTunnel to preserve the workload destination port on the outer connection (PRESERVE_HBONE_DEST_PORT=true)")
	flags.Int("ztunnel-endpoint-event-channel-buffer-size", 1, "Buffer size for the ztunnel endpoint event channel")
	flags.MarkHidden("ztunnel-endpoint-event-channel-buffer-size")
}

func (c Config) Validate() error {
	if c.EndpointEventChannelBufferSize < 0 {
		return fmt.Errorf("ztunnel-endpoint-event-channel-buffer-size must be non-negative, got %d", c.EndpointEventChannelBufferSize)
	}
	if c.EnableL4Policy && !c.EnableZTunnel {
		return fmt.Errorf("enable-ztunnel-l4-policy requires enable-ztunnel")
	}
	return nil
}
