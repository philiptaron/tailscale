// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package packet

import (
	"net/netip"
	"testing"
)

func TestICMP4IsError(t *testing.T) {
	// Use literal type numbers, not the ICMP4Type constants, so that this
	// also checks the constants' values.
	tests := []struct {
		name string
		typ  ICMP4Type
		want bool
	}{
		{"unreachable", 3, true},
		{"time-exceeded", 11, true},
		{"parameter-problem", 12, true},
		{"address-mask-reply", 18, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var p Parsed
			p.Decode(Generate(ICMP4Header{
				IP4Header: IP4Header{
					Src: netip.MustParseAddr("100.64.0.2"),
					Dst: netip.MustParseAddr("100.64.0.1"),
				},
				Type: tt.typ,
			}, make([]byte, 4))) // IsError needs 8 bytes of ICMP
			if got := p.IsError(); got != tt.want {
				t.Errorf("IsError() = %v, want %v", got, tt.want)
			}
		})
	}
}
