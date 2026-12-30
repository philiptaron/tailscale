// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"net/netip"
	"testing"
)

func TestIsPublic(t *testing.T) {
	for ip, want := range map[string]bool{
		"8.8.8.8":              true,
		"203.0.113.5":          true,
		"::ffff:8.8.8.8":       true,
		"2001:4860:4860::8888": true,
		"0.1.2.3":              false,
		"10.1.0.2":             false,
		"100.64.0.1":           false,
		"127.0.0.1":            false,
		"169.254.169.254":      false,
		"172.16.0.1":           false,
		"192.168.1.1":          false,
		"224.0.0.251":          false,
		"240.0.0.2":            false,
		"255.255.255.255":      false,
		"::1":                  false,
		"::ffff:10.1.0.2":      false,
		"64:ff9b::a01:2":       false,
		"fd00:1::2":            false,
		"fd7a:115c:a1e0::1":    false,
		"fe80::1":              false,
		"ff02::1":              false,
	} {
		if got := isPublic(netip.MustParseAddr(ip)); got != want {
			t.Errorf("isPublic(%s) = %v, want %v", ip, got, want)
		}
	}
}
