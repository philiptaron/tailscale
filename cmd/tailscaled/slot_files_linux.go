// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"tailscale.com/ipn/store"
	"tailscale.com/net/tsaddr"
	"tailscale.com/paths"
)

// useSlotFiles makes this process keep the files of slot s where that slot's
// belong. It returns an error if a flag or systemd points it at another slot's.
func useSlotFiles(s tsaddr.Slot) error {
	for name, path := range map[string]string{
		"socket":         paths.SlotSocket(int(s)),
		"statedir":       paths.SlotStateDir(int(s)),
		"syspolicy-file": slotPolicyFile(s),
	} {
		// Builds without system policies lack one of the flags.
		if f := flag.Lookup(name); f != nil && !flagGiven(name) {
			f.Value.Set(path)
		}
	}
	if args.statedir == "" && (args.statepath == "" || args.statepath == paths.DefaultTailscaledStateFile()) {
		return errors.New("--statedir is empty, and the default state file is slot 0's")
	}

	for _, name := range []string{"socket", "state", "statedir", "syspolicy-file"} {
		f := flag.Lookup(name)
		if f == nil {
			continue
		}
		path, sealed := strings.CutPrefix(f.Value.String(), store.TPMPrefix)
		if path == "" || store.HasKnownProviderPrefix(path) {
			continue
		}
		// From here on use the path that is checked here. The kernel would
		// follow a link before a ".." after it.
		path = filepath.Clean(path)
		if err := checkNotOtherSlots(s, path); err != nil {
			return fmt.Errorf("--%s=%s: %w", name, f.Value, err)
		}
		if sealed {
			path = store.TPMPrefix + path
		}
		f.Value.Set(path)
	}

	// logpolicy keeps the ID under which tailscaled logs here.
	if dir := os.Getenv("STATE_DIRECTORY"); dir != "" {
		if err := checkNotOtherSlots(s, dir); err != nil {
			return fmt.Errorf("STATE_DIRECTORY=%s in the environment: %w", dir, err)
		}
	}
	return nil
}

// slotPolicyFile returns the default path of a slot's system policy file.
func slotPolicyFile(s tsaddr.Slot) string {
	if s == 0 {
		return "/etc/tailscale/syspolicy.json"
	}
	return fmt.Sprintf("/etc/tailscale-%d/syspolicy.json", s)
}

// slotDirs returns the directories in which a slot has its files by default.
func slotDirs(s tsaddr.Slot) []string {
	dirs := []string{
		filepath.Dir(paths.SlotSocket(int(s))),
		paths.SlotStateDir(int(s)),
		filepath.Dir(slotPolicyFile(s)),
	}
	if s == 0 {
		// tailscaled.service says so. The default is in /var/run, which
		// isn't always the same.
		dirs = append(dirs, "/run/tailscale")
	}
	return dirs
}

// checkNotOtherSlots returns an error if path is, or is in, a directory of a slot
// other than s.
func checkNotOtherSlots(s tsaddr.Slot, path string) error {
	path = realPath(path)
	for other := tsaddr.Slot(0); other <= tsaddr.MaxSlot; other++ {
		if other == s {
			continue
		}
		for _, dir := range slotDirs(other) {
			if rest, ok := strings.CutPrefix(path, realPath(dir)); ok && (rest == "" || rest[0] == '/') {
				return fmt.Errorf("that belongs to slot %d", other)
			}
		}
	}
	return nil
}

// realPath returns the absolute path without symbolic links that path stands for,
// whether there is a file or not.
func realPath(path string) string {
	path, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	for range 40 { // as many links as the kernel follows
		// Find the part that exists, or that a dangling link stands for.
		dir, rest := path, ""
		for {
			if real, err := filepath.EvalSymlinks(dir); err == nil {
				return filepath.Join(real, rest)
			}
			if target, err := os.Readlink(dir); err == nil {
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(dir), target)
				}
				path = filepath.Join(target, rest)
				break
			}
			if dir == "/" {
				return path
			}
			dir, rest = filepath.Dir(dir), filepath.Join(filepath.Base(dir), rest)
		}
	}
	return path
}
