// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android

package main

import (
	"net"
	"slices"
	"testing"

	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tstest"
)

func TestHideOtherSlotsInterfaces(t *testing.T) {
	if !netmon.HookFilterInterfaces.IsSet() {
		t.Error("tailscaled doesn't filter the host's interfaces")
	}
	all := []string{"lo", "eth0", "tailscale0", "tailscale1", "tailscale2", "tailscale63", "tailscale64", "tailscale01", "tailscaled"}
	others := []string{"lo", "eth0", "tailscale64", "tailscale01", "tailscaled"}
	t.Cleanup(func() { netmon.SetTailscaleInterfaceProps("", 1) })
	for _, tt := range []struct {
		slot tsaddr.Slot
		tun  string
		name string // of the interface that --tun made, if any
		own  []string
	}{
		{0, "tailscale0", "", []string{"tailscale0"}},
		{0, "tailscale0", "tailscale0", []string{"tailscale0"}},
		{0, "tailscale0,userspace-networking", "", []string{"tailscale0"}},
		// A host may already run its main tailnet on an interface with
		// another name.
		{0, "tailscale2", "", []string{"tailscale0", "tailscale2"}},
		{0, "tailscale%d", "tailscale2", []string{"tailscale0", "tailscale2"}},
		{1, "tailscale1", "", []string{"tailscale1"}},
		{63, "tailscale63", "tailscale63", []string{"tailscale63"}},
	} {
		netmon.SetTailscaleInterfaceProps(tt.name, 1)
		tstest.Replace(t, &slot, tt.slot)
		tstest.Replace(t, &args.tunname, tt.tun)
		var ifs []netmon.Interface
		for _, name := range all {
			ifs = append(ifs, netmon.Interface{Interface: &net.Interface{Name: name}, AltAddrs: []net.Addr{}})
		}
		ifs, err := interfacesForSlot(ifs)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, i := range ifs {
			got = append(got, i.Name)
		}
		want := slices.Concat(others, tt.own)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("slot %d with --tun=%s sees %q; want %q", tt.slot, tt.tun, got, want)
		}
	}
}
