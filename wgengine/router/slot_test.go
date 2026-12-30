// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package router

import (
	"errors"
	"testing"

	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
)

func TestSlotHooks(t *testing.T) {
	var cleaned string
	newRouter := func(name string) func(NewOpts) (Router, error) {
		return func(NewOpts) (Router, error) { return nil, errors.New(name) }
	}
	cleanUp := func(name string) func(logger.Logf, *netmon.Monitor, string) {
		return func(_ logger.Logf, _ *netmon.Monitor, ifName string) { cleaned = name + " " + ifName }
	}
	check := func(want string) {
		t.Helper()
		if _, err := New(t.Logf, nil, nil, nil, nil); err == nil || err.Error() != want {
			t.Errorf("New used %v; want %s", err, want)
		}
		CleanUp(t.Logf, nil, "foo")
		if cleaned != want+" foo" {
			t.Errorf("CleanUp ran %q; want %q", cleaned, want+" foo")
		}
	}

	t.Cleanup(HookNewUserspaceRouter.SetForTest(newRouter("stock")))
	t.Cleanup(HookCleanUp.SetForTest(cleanUp("stock")))
	check("stock")
	t.Cleanup(HookNewSlotRouter.SetForTest(newRouter("slot")))
	t.Cleanup(HookSlotCleanUp.SetForTest(cleanUp("slot")))
	check("slot")
}
