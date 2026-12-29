// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"errors"
	"fmt"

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

// removeSlotPolicy removes the policy rules and routes of an extra slot, which
// outlive a tailscaled that was killed. It leaves alone everything else on the
// host, and in particular what slot 0 installed.
func removeSlotPolicy(s tsaddr.Slot) error {
	conn, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return err
	}
	defer conn.Close()

	var errs []error
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		// The lookup goes first. Without the guard, it would carry the
		// main tailnet's forwarded traffic.
		for _, rule := range []uint32{slotLookupRule, slotGuardRule, slotTargetRule} {
			err := deleteAll(conn, unix.RTM_GETRULE, unix.RTM_DELRULE, family, func(attrs map[uint16]uint32) bool {
				return attrs[unix.FRA_PRIORITY] == rule+uint32(s) && attrs[unix.FRA_PROTOCOL] == unix.RTPROT_KERNEL
			})
			if err != nil {
				errs = append(errs, fmt.Errorf("deleting policy rule %d: %w", rule+uint32(s), err))
			}
		}
		err := deleteAll(conn, unix.RTM_GETROUTE, unix.RTM_DELROUTE, family, func(attrs map[uint16]uint32) bool {
			return attrs[unix.RTA_TABLE] == slotTable+uint32(s)
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("deleting routes in table %d: %w", slotTable+uint32(s), err))
		}
	}
	return errors.Join(errs...)
}

// deleteAll deletes the rules or routes of one IP version that match. The match
// function gets those attributes that are 8-bit or 32-bit numbers.
//
// It sends back each one as the kernel described it, as "ip rule flush" does, so
// that the kernel can't mistake it for another. It finishes when the kernel
// lists no more matches.
func deleteAll(conn *netlink.Conn, get, del netlink.HeaderType, family uint8, match func(attrs map[uint16]uint32) bool) error {
	// Rules and routes both start with a header of this size, and with the
	// address family.
	header := make([]byte, unix.SizeofRtMsg)
	header[0] = family
	for range 5 {
		msgs, err := conn.Execute(netlink.Message{
			Header: netlink.Header{Type: get, Flags: netlink.Request | netlink.Dump},
			Data:   header,
		})
		if errors.Is(err, unix.EAFNOSUPPORT) {
			return nil // The host has IPv6 turned off.
		}
		if err != nil {
			return err
		}
		found := false
		for _, m := range msgs {
			// Without IPv6, the kernel lists the routes of all other
			// families instead.
			if len(m.Data) < len(header) || m.Data[0] != family {
				continue
			}
			ad, err := netlink.NewAttributeDecoder(m.Data[len(header):])
			if err != nil {
				return err
			}
			attrs := map[uint16]uint32{}
			for ad.Next() {
				switch len(ad.Bytes()) {
				case 1:
					attrs[ad.Type()] = uint32(ad.Uint8())
				case 4:
					attrs[ad.Type()] = ad.Uint32()
				}
			}
			if err := ad.Err(); err != nil {
				return err
			}
			if !match(attrs) {
				continue
			}
			found = true
			_, err = conn.Execute(netlink.Message{
				Header: netlink.Header{Type: del, Flags: netlink.Request | netlink.Acknowledge},
				Data:   m.Data,
			})
			if err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
				return err
			}
		}
		if !found {
			return nil
		}
	}
	return errors.New("they keep coming back")
}
