// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android

package main

import (
	"net"
	"net/netip"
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

// TestOwnInterfaceAddresses checks that an extra slot never offers the
// addresses of its own interface to peers.
func TestOwnInterfaceAddresses(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	ip(t, `
		link add eth0 type dummy
		link set eth0 up
		addr add 192.168.1.2/24 dev eth0`)
	for _, name := range []string{"tailscale1", "foo"} {
		ip(t, "link add "+name+" type dummy\n link set "+name+" up")
		tstest.Replace(t, &slot, 1)
		tstest.Replace(t, &args.tunname, name)
		check := func(want ...string) {
			t.Helper()
			ifs, err := netmon.GetInterfaceList()
			if err != nil {
				t.Fatal(err)
			}
			got := []string{}
			for _, i := range ifs {
				if i.Name != name {
					continue
				}
				addrs, err := i.Addrs()
				if err != nil {
					t.Fatal(err)
				}
				for _, a := range addrs {
					if !a.(*net.IPNet).IP.IsLinkLocalUnicast() {
						got = append(got, a.String())
					}
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("addresses of %s = %q; want %q", name, got, want)
			}
			regular, _, err := netmon.LocalAddresses()
			if err != nil {
				t.Fatal(err)
			}
			if want := []netip.Addr{netip.MustParseAddr("192.168.1.2")}; !slices.Equal(regular, want) {
				t.Errorf("addresses to offer to peers = %v; want %v", regular, want)
			}
		}
		check()
		ip(t, "addr add 240.57.66.122/32 dev "+name+"\n addr add fd7a:115c:a201::7/128 dev "+name)
		check("100.121.66.122/32", "fd7a:115c:a1e0::7/128")
		ip(t, "link del "+name)
	}
}
