// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsaddr

import (
	"net/netip"
	"testing"

	"go4.org/netipx"
)

func TestParseSlot(t *testing.T) {
	for in, want := range map[string]Slot{"0": 0, "1": 1, "63": 63} {
		if got, err := ParseSlot(in); got != want || err != nil {
			t.Errorf("ParseSlot(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "64", "-1", "-0", "+1", "01", " 1", "1.0", "x", "99999999999999999999"} {
		if got, err := ParseSlot(in); err == nil {
			t.Errorf("ParseSlot(%q) = %v; want an error", in, got)
		}
	}
}

func TestSlotTranslation(t *testing.T) {
	for _, tt := range []struct {
		slot          Slot
		tailnet, host string
	}{
		{0, "100.121.66.122", "100.121.66.122"},
		{1, "100.121.66.122", "240.57.66.122"},
		{1, "100.100.100.100", "240.36.100.100"},
		{1, "100.64.0.0", "240.0.0.0"},
		{1, "100.127.255.255", "240.63.255.255"},
		{2, "100.121.66.122", "240.121.66.122"},
		{4, "100.64.0.1", "240.192.0.1"},
		{5, "100.64.0.1", "241.0.0.1"},
		{63, "100.127.255.255", "255.191.255.255"},
		{0, "fd7a:115c:a1e0::53", "fd7a:115c:a1e0::53"},
		{1, "fd7a:115c:a1e0::53", "fd7a:115c:a201::53"},
		{1, "fd7a:115c:a1e0:b1a:0:7:10.1.2.3", "fd7a:115c:a201:b1a:0:7:10.1.2.3"},
		{63, "fd7a:115c:a1e0:ffff:ffff:ffff:ffff:ffff", "fd7a:115c:a23f:ffff:ffff:ffff:ffff:ffff"},
	} {
		tailnet, host := netip.MustParseAddr(tt.tailnet), netip.MustParseAddr(tt.host)
		if got := tt.slot.ToHost(tailnet); got != host {
			t.Errorf("Slot(%d).ToHost(%v) = %v; want %v", tt.slot, tailnet, got, host)
		}
		if got := tt.slot.FromHost(host); got != tailnet {
			t.Errorf("Slot(%d).FromHost(%v) = %v; want %v", tt.slot, host, got, tailnet)
		}
	}

	// These stay as they are in both directions. The last two would be
	// translated in another slot.
	for _, s := range []string{
		"0.0.0.0", "10.0.0.1", "100.63.255.255", "100.128.0.0", "239.255.255.255", "255.255.255.255",
		"::", "fd7a:115c:a1df::1", "fd7a:115c:a1e1::1", "::ffff:100.64.0.1",
		"240.64.0.1", "fd7a:115c:a202::1",
	} {
		ip := netip.MustParseAddr(s)
		if got := Slot(1).ToHost(ip); got != ip {
			t.Errorf("Slot(1).ToHost(%v) = %v; want it unchanged", ip, got)
		}
		if got := Slot(1).FromHost(ip); got != ip {
			t.Errorf("Slot(1).FromHost(%v) = %v; want it unchanged", ip, got)
		}
	}
	if got := Slot(1).ToHost(netip.Addr{}); got.IsValid() {
		t.Errorf("the zero address became %v", got)
	}
}

// TestSlotRanges checks that no two slots share an address, and that no slot
// uses an address that means something else to the host.
func TestSlotRanges(t *testing.T) {
	reserved := netip.MustParsePrefix("240.0.0.0/4")
	ula := netip.MustParsePrefix("fc00::/7")
	seen := map[netip.Prefix]Slot{}
	for s := Slot(0); s <= MaxSlot; s++ {
		r4, r6 := s.IPv4Range(), s.IPv6Range()
		if r4.Bits() != 10 || r4 != r4.Masked() || r6.Bits() != 48 || r6 != r6.Masked() {
			t.Errorf("slot %d: bad ranges %v and %v", s, r4, r6)
		}
		for r, other := range seen {
			if r.Overlaps(r4) || r.Overlaps(r6) {
				t.Errorf("slots %d and %d share %v", other, s, r)
			}
		}
		seen[r4], seen[r6] = s, s
		if s > 0 && !reserved.Contains(netipx.PrefixLastIP(r4)) {
			t.Errorf("slot %d: %v isn't in %v", s, r4, reserved)
		}
		if r4.Contains(netip.MustParseAddr("255.255.255.255")) {
			t.Errorf("slot %d: %v contains the broadcast address", s, r4)
		}
		if !ula.Contains(r6.Addr()) {
			t.Errorf("slot %d: %v isn't in %v", s, r6, ula)
		}
	}
}

func TestSlotOfInterface(t *testing.T) {
	for s := Slot(0); s <= MaxSlot; s++ {
		if got, ok := SlotOfInterface(s.InterfaceName()); got != s || !ok {
			t.Errorf("SlotOfInterface(%q) = %v, %v; want %v", s.InterfaceName(), got, ok, s)
		}
	}
	for _, name := range []string{"", "1", "tailscale", "tailscaled", "tailscale64", "tailscale01", "tailscale1.5", "tailscale-1", "Tailscale1", "eth1"} {
		if got, ok := SlotOfInterface(name); ok {
			t.Errorf("SlotOfInterface(%q) = %v; want none", name, got)
		}
	}
}
