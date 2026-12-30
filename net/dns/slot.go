// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"context"
	"net/netip"

	"tailscale.com/feature"
	"tailscale.com/net/dns/resolver"
)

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

// HookSlotQuery, if set, answers the DNS queries that the manager gets from this
// host, with the help of the manager's resolver. A tailscaled that runs an extra
// tailnet slot sets it at startup, because the host sees the tailnet's addresses
// as different ones.
//
// The parameters and results are those of [resolver.Resolver.Query].
var HookSlotQuery feature.Hook[func(ctx context.Context, r *resolver.Resolver, bs []byte, family string, from netip.AddrPort) (*resolver.Response, error)]

func (m *Manager) query(ctx context.Context, bs []byte, family string, from netip.AddrPort) (*resolver.Response, error) {
	if f, ok := HookSlotQuery.GetOk(); ok {
		return f(ctx, m.resolver, bs, family, from)
	}
	return m.resolver.Query(ctx, bs, family, from)
}
