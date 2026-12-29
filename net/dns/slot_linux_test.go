// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android

package dns

import (
	"testing"

	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus/eventbustest"
)

type fakeSlotConfigurator struct {
	noopManager
	closed bool
}

func (c *fakeSlotConfigurator) Close() error {
	c.closed = true
	return nil
}

// TestHookSlotOSConfigurator checks that the hook covers both ways in which
// tailscaled reaches the host's DNS settings: running, and cleaning up.
func TestHookSlotOSConfigurator(t *testing.T) {
	slotCfg := new(fakeSlotConfigurator)
	var gotName string
	t.Cleanup(HookSlotOSConfigurator.SetForTest(func(_ logger.Logf, _ *health.Tracker, name string) (OSConfigurator, error) {
		gotName = name
		return slotCfg, nil
	}))
	bus := eventbustest.NewBus(t)
	ht := health.NewTracker(bus)

	got, err := NewOSConfigurator(t.Logf, ht, bus, nil, nil, "tailscale1")
	if err != nil {
		t.Fatal(err)
	}
	if got != slotCfg || gotName != "tailscale1" {
		t.Errorf("NewOSConfigurator = %T for %q; want the slot's own, for tailscale1", got, gotName)
	}

	gotName = ""
	CleanUp(t.Logf, netmon.NewStatic(), bus, ht, "tailscale1")
	if !slotCfg.closed || gotName != "tailscale1" {
		t.Errorf("CleanUp didn't use the slot's configurator: closed = %v, name = %q", slotCfg.closed, gotName)
	}
}
