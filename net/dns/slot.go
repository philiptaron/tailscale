// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import "tailscale.com/feature"

// HookSlotConfig, if set, changes each configuration before the manager uses it.
// A tailscaled that runs an extra tailnet slot sets it at startup, to keep only
// what such a tailnet may set. The manager holds a lock while it calls this.
//
// What it returns may depend on more than its argument. When that changes, call
// [Manager.RecompileDNSConfig].
var HookSlotConfig feature.Hook[func(Config) Config]

func slotConfig(cfg Config) Config {
	if f, ok := HookSlotConfig.GetOk(); ok {
		return f(cfg)
	}
	return cfg
}
