// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"tailscale.com/feature"
	"tailscale.com/health"
	"tailscale.com/net/dns"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"
	"tailscale.com/paths"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/router"
)

func init() {
	flag.Func("slot", fmt.Sprintf("`number` of the extra tailnet slot to run beside the host's main tailnet, 1 to %d. Each has its own defaults for --tun, --socket, --statedir and --syspolicy-file. Leave this out to run the main tailnet", tsaddr.MaxSlot), setSlot)
	hookUseSlot.Set(useSlot)
}

func setSlot(v string) error {
	s, err := tsaddr.ParseSlot(v)
	if err != nil {
		return err
	}
	// This isn't the same as no --slot. Whoever starts a slot, like
	// tailscaled@.service, does it in ways that would harm the main tailnet.
	if s == 0 {
		return errors.New("slot 0 is the host's main tailnet; to run that, leave --slot out")
	}
	if flagGiven("slot") && s != slot {
		return fmt.Errorf("already set to %d", slot)
	}
	slot = s
	return nil
}

// flagGiven reports whether the command line has the named flag.
func flagGiven(name string) (given bool) {
	flag.Visit(func(f *flag.Flag) { given = given || f.Name == name })
	return given
}

// useSlot makes this process run an extra slot, with none of what is slot 0's.
func useSlot(s tsaddr.Slot) error {
	if !flagGiven("tun") {
		args.tunname = s.InterfaceName()
	}
	for name := range strings.SplitSeq(args.tunname, ",") {
		if strings.HasPrefix(name, "tap:") {
			return fmt.Errorf("--tun=%s: an extra slot can't use a TAP device", name)
		}
		if other, ok := tsaddr.SlotOfInterface(name); ok && other != s {
			return fmt.Errorf("--tun=%s: that is the interface of slot %d", name, other)
		}
	}
	if err := useSlotFiles(s); err != nil {
		return err
	}

	router.HookNewSlotRouter.Set(func(router.NewOpts) (router.Router, error) {
		return nil, errors.New("extra slots can't use a network interface yet")
	})
	router.HookSlotCleanUp.Set(func(logf logger.Logf, _ *netmon.Monitor, ifName string) {
		cleanUpSlot(logf, s, ifName)
	})
	dns.HookSlotOSConfigurator.Set(func(logger.Logf, *health.Tracker, string) (dns.OSConfigurator, error) {
		return dns.NewNoopManager()
	})
	if args.cleanUp {
		return nil
	}

	// "systemctl status" shows these messages. Some suggest a command.
	if status, ok := feature.HookSystemdStatus.GetOk(); ok {
		// Set doesn't replace a hook, so clear it first.
		feature.HookSystemdStatus = feature.Hook[func(string, ...any)]{}
		feature.HookSystemdStatus.Set(func(format string, args ...any) {
			status("%s", strings.ReplaceAll(fmt.Sprintf(format, args...), "'tailscale ", fmt.Sprintf("'tailscale --slot=%d ", s)))
		})
	}

	if err := checkSlotFeatures(feature.Registered()); err != nil {
		return err
	}
	restrictControlServer()

	// logpolicy keeps the ID under which tailscaled logs in systemd's state
	// directory. Without systemd, it would use slot 0's directory and so
	// slot 0's ID.
	if os.Getenv("STATE_DIRECTORY") == "" {
		dir := cmp.Or(args.statedir, paths.SlotStateDir(int(s)))
		if err := paths.MkStateDir(dir); err != nil {
			return err
		}
		os.Setenv("STATE_DIRECTORY", dir)
	}
	return nil
}

// cleanUpSlot removes what a tailscaled that ran the slot left on the host. The
// caller has checked that no tailscaled uses the interface ifName.
func cleanUpSlot(logf logger.Logf, s tsaddr.Slot, ifName string) {
	// With another --tun, the slot's usual interface may still be in use.
	if own := s.InterfaceName(); ifName != own && router.InterfaceInUse(own) {
		logf("%s is in use by another process; skipping cleanup of slot %d", own, s)
		return
	}
	if err := removeSlotPolicy(s); err != nil {
		logf("cleanup of slot %d: %v", s, err)
	}
}
