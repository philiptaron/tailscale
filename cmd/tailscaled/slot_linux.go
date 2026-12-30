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

	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/feature"
	"tailscale.com/health"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/net/dns"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tstun"
	"tailscale.com/paths"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/router"
)

func init() {
	flag.Func("slot", fmt.Sprintf("`number` of the extra tailnet slot to run beside the host's main tailnet, 1 to %d. Each has its own interface, and its own defaults for --socket, --statedir and --syspolicy-file. Leave this out to run the main tailnet", tsaddr.MaxSlot), setSlot)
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
	// Slot 0 and other programs know the interface by its name. And without one,
	// as with userspace-networking, the slot's peers would reach the services on
	// this host's loopback interface.
	if own := s.InterfaceName(); !flagGiven("tun") {
		args.tunname = own
	} else if args.tunname != own {
		return fmt.Errorf("--tun=%s: slot %d can use only %s", args.tunname, s, own)
	}
	if err := useSlotFiles(s); err != nil {
		return err
	}
	if own := s.InterfaceName(); interfaceInUse(own) {
		return fmt.Errorf("%s is in use by another process", own)
	}

	newTUN := tstunNew
	tstunNew = func(logf logger.Logf, tunName string) (tun.Device, string, error) {
		dev, devName, err := newTUN(logf, tunName)
		if err != nil {
			return nil, "", err
		}
		return tstun.NewSlotDevice(logf, s, dev), devName, nil
	}
	d := &slotDNS{slot: s}
	useSlotDNS(d)
	router.HookNewSlotRouter.Set(func(opts router.NewOpts) (router.Router, error) {
		r, err := newSlotRouter(s, opts)
		if err != nil {
			return nil, err
		}
		d.logf, d.health, d.routes = opts.Logf, opts.Health, r
		return r, nil
	})
	// tailscaled has checked that no other one uses the interface.
	router.HookSlotCleanUp.Set(func(logf logger.Logf, _ *netmon.Monitor, _ string) {
		if err := removeSlotPolicy(s); err != nil {
			logf("cleanup of slot %d: %v", s, err)
		}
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
	ipnlocal.RefusePeerAPIDNS = true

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
