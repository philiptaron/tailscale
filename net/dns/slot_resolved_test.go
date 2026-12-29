// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && !ts_omit_resolved

package dns

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
	"tailscale.com/tstest"
	"tailscale.com/util/dnsname"
)

// resolvedProps stands in for resolved, and has only these properties.
type resolvedProps struct {
	dbus.BusObject
	props map[string]dbus.Variant
}

func (r resolvedProps) CallWithContext(_ context.Context, _ string, _ dbus.Flags, args ...any) *dbus.Call {
	return &dbus.Call{Body: []any{r.props[args[1].(string)]}}
}

// TestResolvedIgnoresSlotLinks checks that slot 0 doesn't take the DNS servers
// and search domains of other slots for the host's own.
func TestResolvedIgnoresSlotLinks(t *testing.T) {
	const slot0 = 7
	links := map[int]string{2: "eth0", slot0: "tailscale0", 8: "tailscale1", 9: "tailscale63", 10: "tailscale64"}
	tstest.Replace(t, &slotLinkName, func(idx int) (string, error) {
		if name, ok := links[idx]; ok {
			return name, nil
		}
		return "", errors.New("no such interface")
	})
	ip := func(s string) []byte { return netip.MustParseAddr(s).AsSlice() }
	resolved := resolvedProps{props: map[string]dbus.Variant{
		"DNS": dbus.MakeVariantWithSignature([][]any{
			{int32(0), int32(unix.AF_INET), ip("1.1.1.1")}, // global
			{int32(2), int32(unix.AF_INET), ip("192.168.1.1")},
			{int32(8), int32(unix.AF_INET), ip("240.36.100.100")},       // slot 1: skip
			{int32(9), int32(unix.AF_INET6), ip("fd7a:115c:a23f::53")},  // slot 63: skip
			{int32(10), int32(unix.AF_INET), ip("10.0.0.1")},            // not a slot
			{int32(99), int32(unix.AF_INET6), ip("2001:4860:4860::88")}, // a link that just went away
		}, dbus.ParseSignatureMust("a(iiay)")),
		"Domains": dbus.MakeVariantWithSignature([][]any{
			{int32(0), "global.example", false},
			{int32(2), "lan.example", false},
			{int32(8), "work-net.ts.net", false}, // slot 1: skip
			{int32(9), "other.ts.net", false},    // slot 63: skip
		}, dbus.ParseSignatureMust("a(isb)")),
	}}

	servers, err := getResolvedProperty(t.Context(), resolved, "DNS")
	if err != nil {
		t.Fatal(err)
	}
	gotServers, err := parseResolvedDNS(servers.Value(), slot0, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantServers := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("192.168.1.1"),
		netip.MustParseAddr("10.0.0.1"),
		netip.MustParseAddr("2001:4860:4860::88"),
	}
	if !slices.Equal(gotServers, wantServers) {
		t.Errorf("DNS servers = %v; want %v", gotServers, wantServers)
	}

	domains, err := getResolvedProperty(t.Context(), resolved, "Domains")
	if err != nil {
		t.Fatal(err)
	}
	gotDomains, err := parseResolvedDomains(domains.Value(), slot0)
	if err != nil {
		t.Fatal(err)
	}
	if want := []dnsname.FQDN{"global.example.", "lan.example."}; !slices.Equal(gotDomains, want) {
		t.Errorf("search domains = %v; want %v", gotDomains, want)
	}
}
