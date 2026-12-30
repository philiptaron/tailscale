// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/sys/unix"
	"tailscale.com/net/dns/resolvconffile"
)

// hostDNSFiles are files in the format of resolv.conf that can list the host's DNS
// servers. Which of them do depends on the programs that the host uses.
var hostDNSFiles = []string{
	resolvconffile.Path,
	"/etc/resolv.pre-tailscale-backup.conf", // while slot 0 has replaced that one
	"/run/systemd/resolve/resolv.conf",
	"/run/NetworkManager/no-stub-resolv.conf",
}

// hostDNSServers returns the addresses of the host's DNS servers. That can include
// an extra slot's own server, but no subnet route is for its address.
func hostDNSServers() []netip.Addr {
	var ret []netip.Addr
	for _, name := range hostDNSFiles {
		conf, err := resolvconffile.ParseFile(name)
		if err != nil {
			continue // Most hosts don't have all of them.
		}
		for _, ip := range conf.Nameservers {
			ret = append(ret, ip.WithZone("").Unmap())
		}
	}
	slices.SortFunc(ret, netip.Addr.Compare)
	return slices.Compact(ret)
}

// hostDNSDirs returns the directories to watch for changes of hostDNSFiles.
func hostDNSDirs() []string {
	var ret []string
	for _, name := range hostDNSFiles {
		if target, err := filepath.EvalSymlinks(name); err == nil {
			ret = append(ret, filepath.Dir(target))
		}
		// The directory may not exist yet, so watch those above it, too.
		for dir := filepath.Dir(name); dir != "/"; dir = filepath.Dir(dir) {
			ret = append(ret, dir)
		}
	}
	slices.Sort(ret)
	return slices.Compact(ret)
}

// watchHostDNS calls changed when hostDNSServers returns something new, until
// inotify, which is an inotify instance, is closed.
func watchHostDNS(inotify *os.File, changed func()) {
	conn, err := inotify.SyscallConn()
	if err != nil {
		return
	}
	buf := make([]byte, 4096)
	var last []netip.Addr
	for {
		// This changes nothing for those that it watches already.
		if err := conn.Control(func(fd uintptr) {
			for _, dir := range hostDNSDirs() {
				unix.InotifyAddWatch(int(fd), dir, unix.IN_CREATE|unix.IN_MOVED_TO|unix.IN_CLOSE_WRITE|unix.IN_DELETE|unix.IN_ONLYDIR)
			}
		}); err != nil {
			return
		}
		if servers := hostDNSServers(); !slices.Equal(servers, last) {
			last = servers
			changed()
		}
		if _, err := inotify.Read(buf); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond) // for the rest of the changes
	}
}
