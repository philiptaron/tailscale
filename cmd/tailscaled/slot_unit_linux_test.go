// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"os"
	"slices"
	"strings"
	"testing"

	"tailscale.com/paths"
)

// readUnit returns the settings of a systemd unit file as "Name=value" lines.
func readUnit(t *testing.T, name string) (ret []string) {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(b)) {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "=") && !strings.HasPrefix(line, "#") {
			ret = append(ret, line)
		}
	}
	return ret
}

// TestSlotUnit checks that tailscaled@.service agrees with what --slot does, and
// follows changes that upstream makes to tailscaled.service.
func TestSlotUnit(t *testing.T) {
	unit := readUnit(t, "tailscaled@.service")

	slot1 := strings.Split(strings.ReplaceAll(strings.Join(unit, "\n"), "%i", "1"), "\n")
	for _, want := range []string{
		"Environment=TS_DISABLE_FEATURE=" + slotDisabledFeatures,
		"RuntimeDirectory=" + strings.TrimSuffix(strings.TrimPrefix(paths.SlotSocket(1), "/run/"), "/tailscaled.sock"),
		"StateDirectory=" + strings.TrimPrefix(paths.SlotStateDir(1), "/var/lib/"),
	} {
		if !slices.Contains(slot1, want) {
			t.Errorf("tailscaled@1.service lacks %q", want)
		}
	}

	// Everything else is as in tailscaled.service.
	same := func(lines []string) (ret []string) {
		for _, line := range lines {
			switch name, _, _ := strings.Cut(line, "="); name {
			case "Description", "Environment", "EnvironmentFile", "ExecStart", "ExecStopPost", "WantedBy":
			default:
				ret = append(ret, strings.ReplaceAll(line, "tailscale-%i", "tailscale"))
			}
		}
		return ret
	}
	if got, want := same(unit), same(readUnit(t, "tailscaled.service")); !slices.Equal(got, want) {
		t.Errorf("tailscaled@.service has\n%s\nwant, as in tailscaled.service,\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestSlotUnitCommands runs the commands of tailscaled@1.service, and those of
// tailscaled@0.service, which must not run the main tailnet or clean up after it.
func TestSlotUnitCommands(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	run := func(instance, setting string) (output string, _ error) {
		var env, flags string
		for _, line := range readUnit(t, "tailscaled@.service") {
			name, value, _ := strings.Cut(strings.ReplaceAll(line, "%i", instance), "=")
			switch name {
			case "Environment":
				env = value
			case setting:
				flags = strings.TrimPrefix(value, "/usr/sbin/tailscaled ")
			}
		}
		if flags == "" {
			t.Fatalf("tailscaled@.service has no %s", setting)
		}
		cmd := tailscaled(t, flags)
		cmd.Env = append(cmd.Env, printArgsEnv+"=1", env)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	for _, setting := range []string{"ExecStart", "ExecStopPost"} {
		if out, err := run("1", setting); err != nil || !strings.Contains(out, "tun=tailscale1 socket=/run/tailscale-1/tailscaled.sock") {
			t.Errorf("%s of tailscaled@1: %v\n%s", setting, err, out)
		}
		if out, err := run("0", setting); err == nil || !strings.Contains(out, "leave --slot out") {
			t.Errorf("%s of tailscaled@0: %v\n%s\nwant it to refuse", setting, err, out)
		}
	}
}
