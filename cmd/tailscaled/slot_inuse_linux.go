// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// interfaceInUse reports whether another process has the named network interface
// open. That is a running tailscaled. One that was just killed has it a little
// longer, so this waits a second for it.
//
// Since 1.107, tailscaled itself checks this, in all slots.
func interfaceInUse(name string) bool {
	for range 40 {
		flags, err := os.ReadFile("/sys/class/net/" + name + "/tun_flags")
		if err != nil {
			return false // There's no such interface.
		}
		n, err := strconv.ParseUint(strings.TrimSpace(string(flags)), 0, 32)
		if err != nil || n&unix.IFF_PERSIST != 0 {
			return false // It exists without a process.
		}
		time.Sleep(25 * time.Millisecond)
	}
	return true
}
