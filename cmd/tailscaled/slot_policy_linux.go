// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"errors"
	"fmt"
	"slices"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
	"tailscale.com/net/tsaddr"
)

// An extra slot has three policy rules for each IP version, and one routing
// table. For slot 1 they are:
//
//	3901: from all iif tailscale0 goto 4101 proto kernel
//	4001: from all fwmark 0/0xff0000 lookup 4001 proto kernel
//	4101: from all nop proto kernel
//
// The first keeps traffic that the host forwards for the main tailnet's peers
// out of the slot. The second sends everything else there, except Tailscale's
// own encrypted packets, which carry a mark. The third is only the target of
// the first, so that a slot doesn't depend on any rule that isn't its own.
//
// They are marked as the kernel's because systemd-networkd deletes policy rules
// that it doesn't know, except those.
const (
	slotGuardRule  = 3900
	slotLookupRule = 4000
	slotTargetRule = 4100
	slotTable      = 4000
)

// slot0Table is the routing table of the main tailnet. The router package has it
// as tailscaleRouteTable.
const slot0Table = 52

// fwmarkMask is the part of a packet's mark that is Tailscale's.
const fwmarkMask = 0xff0000

type policyRule struct {
	priority uint32
	action   uint8
	attrs    func(*netlink.AttributeEncoder)
}

// slotRules returns the policy rules of a slot. Each rule needs the ones before
// it: the guard does nothing without its target, and without the guard, the
// lookup would carry the main tailnet's forwarded traffic.
func slotRules(s tsaddr.Slot) []policyRule {
	n := uint32(s)
	return []policyRule{
		{slotTargetRule + n, unix.FR_ACT_NOP, func(*netlink.AttributeEncoder) {}},
		{slotGuardRule + n, unix.FR_ACT_GOTO, func(ae *netlink.AttributeEncoder) {
			ae.String(unix.FRA_IIFNAME, tsaddr.Slot(0).InterfaceName())
			ae.Uint32(unix.FRA_GOTO, slotTargetRule+n)
		}},
		{slotLookupRule + n, unix.FR_ACT_TO_TBL, func(ae *netlink.AttributeEncoder) {
			ae.Uint32(unix.FRA_FWMARK, 0)
			ae.Uint32(unix.FRA_FWMASK, fwmarkMask)
			ae.Uint32(unix.FRA_TABLE, slotTable+n)
		}},
	}
}

// addRule adds a policy rule, unless the host has it already.
func (c *rtnl) addRule(family uint8, r policyRule) error {
	header := make([]byte, unix.SizeofRtMsg)
	header[0], header[7] = family, r.action
	err := c.change(unix.RTM_NEWRULE, netlink.Create|netlink.Excl, header, func(ae *netlink.AttributeEncoder) {
		ae.Uint32(unix.FRA_PRIORITY, r.priority)
		ae.Uint8(unix.FRA_PROTOCOL, unix.RTPROT_KERNEL)
		r.attrs(ae)
	})
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("adding %s policy rule %d: %w", ipVersion(family), r.priority, err)
	}
	return nil
}

func (c *rtnl) deleteRule(family uint8, r policyRule) error {
	err := c.deleteAll(unix.RTM_GETRULE, unix.RTM_DELRULE, family, func(o rtnlObject) bool {
		return o.num(unix.FRA_PRIORITY) == r.priority && o.num(unix.FRA_PROTOCOL) == unix.RTPROT_KERNEL
	})
	if err != nil {
		return fmt.Errorf("deleting %s policy rule %d: %w", ipVersion(family), r.priority, err)
	}
	return nil
}

// removeSlotPolicy removes the policy rules and routes of an extra slot, which
// outlive a tailscaled that was killed. It leaves alone everything else on the
// host, and in particular what slot 0 installed.
func removeSlotPolicy(s tsaddr.Slot) error {
	conn, err := dialRTNL()
	if err != nil {
		return err
	}
	defer conn.Close()

	var errs []error
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		for _, rule := range slices.Backward(slotRules(s)) {
			if err := conn.deleteRule(family, rule); err != nil {
				// Leave the rest, because this one needs it.
				errs = append(errs, err)
				break
			}
		}
		err := conn.deleteAll(unix.RTM_GETROUTE, unix.RTM_DELROUTE, family, func(o rtnlObject) bool {
			return o.num(unix.RTA_TABLE) == slotTable+uint32(s)
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("deleting %s routes in table %d: %w", ipVersion(family), slotTable+uint32(s), err))
		}
	}
	return errors.Join(errs...)
}
