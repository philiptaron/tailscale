// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsaddr

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Slot is the number of one tailnet's place on a host that joins several
// tailnets at once.
//
// All tailnets use the same address ranges, so the host can only tell them
// apart if it sees each one under different addresses. Slot 0 is the host's
// main tailnet and keeps Tailscale's own ranges. The others, 1 to [MaxSlot],
// each get a range of the same size. An address keeps its position within the
// range, so translating it needs no state.
type Slot int

// MaxSlot is the highest slot. A 64th range would fit in 240.0.0.0/4, but it
// contains the broadcast address, 255.255.255.255.
const MaxSlot = 63

// ParseSlot parses a slot number. It accepts only the usual spelling, so "01"
// is an error, because the number also appears in the names of interfaces,
// services and directories.
func ParseSlot(s string) (Slot, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > MaxSlot || strconv.Itoa(n) != s {
		return 0, fmt.Errorf("invalid slot %q: slots are 0 to %d", s, MaxSlot)
	}
	return Slot(n), nil
}

// IPv4Range returns the range that stands for [CGNATRange] on the host: that
// range itself for slot 0, and otherwise a /10 within 240.0.0.0/4.
func (s Slot) IPv4Range() netip.Prefix {
	if s == 0 {
		return CGNATRange()
	}
	n := 240<<24 + uint32(s-1)<<22
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16)}), 10)
}

// IPv6Range returns the range that stands for [TailscaleULARange] on the host:
// that range itself for slot 0, and otherwise fd7a:115c:a2TT::/48, where TT is
// the slot in hexadecimal.
func (s Slot) IPv6Range() netip.Prefix {
	if s == 0 {
		return TailscaleULARange()
	}
	return netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 0x7a, 0x11, 0x5c, 0xa2, byte(s)}), 48)
}

// ToHost returns the address under which the host sees ip, an address in the
// slot's tailnet. Addresses outside Tailscale's ranges, such as those in subnet
// routes, are returned unchanged.
func (s Slot) ToHost(ip netip.Addr) netip.Addr {
	if ip.Is4() {
		return moveAddr(ip, CGNATRange(), s.IPv4Range())
	}
	return moveAddr(ip, TailscaleULARange(), s.IPv6Range())
}

// FromHost is the inverse of [Slot.ToHost]. Addresses outside the slot's ranges
// are returned unchanged.
func (s Slot) FromHost(ip netip.Addr) netip.Addr {
	if ip.Is4() {
		return moveAddr(ip, s.IPv4Range(), CGNATRange())
	}
	return moveAddr(ip, s.IPv6Range(), TailscaleULARange())
}

// moveAddr returns the address at ip's position in the range to, or ip itself
// if it isn't in the range from. The ranges must be the same size.
func moveAddr(ip netip.Addr, from, to netip.Prefix) netip.Addr {
	if !from.Contains(ip) {
		return ip
	}
	if ip.Is4() {
		b, t := ip.As4(), to.Addr().As4()
		b[0], b[1] = t[0], t[1]|b[1]&0x3f // a /10
		return netip.AddrFrom4(b)
	}
	b, t := ip.As16(), to.Addr().As16()
	copy(b[:6], t[:6]) // a /48
	return netip.AddrFrom16(b)
}

// InterfaceName returns the name of the slot's network interface on Linux.
func (s Slot) InterfaceName() string {
	return fmt.Sprintf("tailscale%d", int(s))
}

// SlotOfInterface returns the slot whose network interface has the given name.
func SlotOfInterface(name string) (_ Slot, ok bool) {
	n, ok := strings.CutPrefix(name, "tailscale")
	if !ok {
		return 0, false
	}
	s, err := ParseSlot(n)
	return s, err == nil
}
