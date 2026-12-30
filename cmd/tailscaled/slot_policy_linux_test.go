// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// addOthersPolicy adds rules and routes like those of slot 0 and slot 2, and
// some that resemble slot 1's.
func addOthersPolicy(t *testing.T) {
	t.Helper()
	ip(t, `
		link add tailscale0 type dummy
		link set tailscale0 addrgenmode none up
		route add 100.64.0.1 dev tailscale0 table 52
		route add throw 192.168.1.0/24 table 52
		-6 route add fd7a:115c:a1e0::/48 dev tailscale0 table 52
		route add 240.64.0.0/10 dev tailscale0 table 4002
		-6 route add throw fd00:1::/64 table 4002`)
	for _, family := range []string{"-4", "-6"} {
		ip(t, strings.ReplaceAll(`
			F rule add pref 5210 fwmark 0x80000/0xff0000 lookup main
			F rule add pref 5230 fwmark 0x80000/0xff0000 lookup default
			F rule add pref 5250 fwmark 0x80000/0xff0000 unreachable
			F rule add pref 5270 lookup 52
			F rule add pref 4102 nop protocol kernel
			F rule add pref 3902 iif tailscale0 goto 4102 protocol kernel
			F rule add pref 4002 fwmark 0/0xff0000 lookup 4002 protocol kernel
			F rule add pref 4001 fwmark 0/0xff0000 lookup 4001 protocol static
			F rule add pref 4000 lookup 4001 protocol kernel`, "F", family))
	}
}

// addSlot1Policy adds what slot 1 installs. All of it survives slot 1's
// interface, which the test doesn't make.
func addSlot1Policy(t *testing.T) {
	t.Helper()
	ip(t, `
		route add 240.0.0.0/10 dev lo table 4001
		route add 10.0.0.0/8 dev lo table 4001
		route add throw 10.1.0.0/16 table 4001
		-6 route add fd7a:115c:a201::/48 dev lo table 4001
		-6 route add throw fd00:2::/64 table 4001`)
	for _, family := range []string{"-4", "-6"} {
		ip(t, strings.ReplaceAll(`
			F rule add pref 4101 nop protocol kernel
			F rule add pref 3901 iif tailscale0 goto 4101 protocol kernel
			F rule add pref 4001 fwmark 0/0xff0000 lookup 4001 protocol kernel`, "F", family))
	}
}

// setRTNLFault makes changes to the host's addresses, routes and rules fail when f
// returns an error for them.
func setRTNLFault(t *testing.T, f func(netlink.Message) error) {
	rtnlFault = f
	t.Cleanup(func() { rtnlFault = nil })
}

// TestRemoveSlotPolicyFailure checks that a lookup rule which can't be removed
// keeps the rules that hold back the main tailnet's forwarded traffic.
func TestRemoveSlotPolicyFailure(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	for _, tt := range []struct {
		family uint8
		flag   string
	}{{unix.AF_INET, "-4"}, {unix.AF_INET6, "-6"}} {
		none := ip(t, "-4 rule show\n-6 rule show")
		addSlot1Policy(t)
		rules := ip(t, tt.flag+" rule show")
		errFault := errors.New("no")
		setRTNLFault(t, func(m netlink.Message) error {
			if m.Header.Type == unix.RTM_DELRULE && m.Data[0] == tt.family {
				ad, err := netlink.NewAttributeDecoder(m.Data[unix.SizeofRtMsg:])
				if err != nil {
					return err
				}
				for ad.Next() {
					if ad.Type() == unix.FRA_PRIORITY && ad.Uint32() == 4001 {
						return errFault
					}
				}
			}
			return nil
		})
		if err := removeSlotPolicy(1); !errors.Is(err, errFault) {
			t.Errorf("%s: got error %v; want %v", tt.flag, err, errFault)
		}
		if got := ip(t, tt.flag+" rule show"); got != rules {
			t.Errorf("%s: rules after a failure to remove the lookup:\n%s\nwant:\n%s", tt.flag, got, rules)
		}
		rtnlFault = nil
		if err := removeSlotPolicy(1); err != nil {
			t.Fatal(err)
		}
		if got := ip(t, "-4 rule show\n-6 rule show"); got != none {
			t.Errorf("%s: rules after trying again:\n%s\nwant:\n%s", tt.flag, got, none)
		}
	}
}

func TestRemoveSlotPolicy(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	addOthersPolicy(t)
	before := hostPolicy(t)
	addSlot1Policy(t)
	if hostPolicy(t) == before {
		t.Fatal("the test's own setup did nothing")
	}

	watch, err := netlink.Dial(unix.NETLINK_ROUTE, &netlink.Config{
		Groups: 1<<(unix.RTNLGRP_IPV4_RULE-1) | 1<<(unix.RTNLGRP_IPV6_RULE-1),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer watch.Close()
	if err := removeSlotPolicy(1); err != nil {
		t.Fatal(err)
	}
	if after := hostPolicy(t); after != before {
		t.Errorf("rules and routes after removing slot 1:\n%s\nwant:\n%s", after, before)
	}

	// The lookup rule must never be there without the guard.
	watch.SetReadDeadline(time.Now().Add(5 * time.Second))
	var order []uint32
	for len(order) < 6 {
		msgs, err := watch.Receive()
		if err != nil {
			t.Fatalf("after the deletions %v: %v", order, err)
		}
		for _, m := range msgs {
			ad, err := netlink.NewAttributeDecoder(m.Data[unix.SizeofRtMsg:])
			if err != nil {
				t.Fatal(err)
			}
			for ad.Next() {
				if ad.Type() == unix.FRA_PRIORITY {
					order = append(order, ad.Uint32())
				}
			}
		}
	}
	if order[0] != 4001 || order[3] != 4001 {
		t.Errorf("rules were removed in the order %v; want 4001 first for each IP version", order)
	}

	// A daemon that crashed may have left only some of it.
	addSlot1Policy(t)
	ip(t, "-4 rule del pref 3901\n -6 route flush table 4001")
	if err := removeSlotPolicy(1); err != nil {
		t.Fatal(err)
	}
	if err := removeSlotPolicy(1); err != nil {
		t.Errorf("with nothing left to remove: %v", err)
	}
	if after := hostPolicy(t); after != before {
		t.Errorf("rules and routes after the second removal:\n%s\nwant:\n%s", after, before)
	}
}
