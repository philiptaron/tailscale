// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android

package dns

import (
	"tailscale.com/feature"
	"tailscale.com/health"
	"tailscale.com/types/logger"
)

// HookSlotOSConfigurator, if set, replaces the choice of a DNS configurator for
// this host. A tailscaled that runs an extra tailnet slot sets it at startup.
// The host's own DNS settings, such as /etc/resolv.conf, belong to slot 0, so an
// extra slot must not write them, nor restore them when it cleans up.
var HookSlotOSConfigurator feature.Hook[func(logf logger.Logf, health *health.Tracker, interfaceName string) (OSConfigurator, error)]
