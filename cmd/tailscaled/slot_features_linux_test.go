// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"os/exec"
	"slices"
	"strings"
	"testing"

	"tailscale.com/feature"
	"tailscale.com/feature/featuretags"
	"tailscale.com/ipn/ipnext"
)

// slotDisabledFeatures is what tailscaled needs in TS_DISABLE_FEATURE to run an
// extra slot.
const slotDisabledFeatures = "c2n,captiveportal,clientupdate,conn25,portlist,remoteconfig"

// cliFeatures are those of slotFeatures that only the tailscale command has. A
// tailscaled built with ts_include_cli has them, too.
var cliFeatures = []string{"awsparamstore", "identityfederation", "oauthkey"}

// TestSlotFeaturesWithCLI runs the other tests in this file on a tailscaled that
// is also the tailscale command, which is how nixpkgs and others build it.
func TestSlotFeaturesWithCLI(t *testing.T) {
	if beCLI != nil {
		t.Skip("this is such a build")
	}
	out, err := exec.Command("go", "test", "-tags=ts_include_cli", "-v", "-run=^TestSlotFeatures(Reviewed)?$", ".").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestSlotFeaturesReviewed") {
		t.Errorf("go test: %v\n%s", err, out)
	}
}

func TestSlotFeatures(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	for _, tt := range []struct{ flags, disabled, wantErr string }{
		{"--slot=1", slotDisabledFeatures, ""},
		{"--slot=1", slotDisabledFeatures + ",ssh", ""},
		{"--slot=1", "", "TS_DISABLE_FEATURE=" + slotDisabledFeatures + " "},
		{"--slot=1", "ssh,c2n", "these features: captiveportal, clientupdate, conn25, portlist, remoteconfig; turn them off with TS_DISABLE_FEATURE=" + slotDisabledFeatures + ",ssh "},
		{"", "", ""},
		// Cleaning up needs no features.
		{"--slot=1 --cleanup", "", ""},
	} {
		cmd := tailscaled(t, tt.flags)
		cmd.Env = append(cmd.Env, printArgsEnv+"=1", "TS_DISABLE_FEATURE="+tt.disabled)
		out, err := cmd.CombinedOutput()
		if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(string(out), tt.wantErr)) {
			t.Errorf("tailscaled %s with TS_DISABLE_FEATURE=%s: %v\n%s\nwant an error with %q", tt.flags, tt.disabled, err, out, tt.wantErr)
		}
	}
}

// TestSlotFeaturesReviewed fails when a new release has a feature that nobody
// has considered for extra slots. See slotFeatures.
func TestSlotFeaturesReviewed(t *testing.T) {
	if err := checkSlotFeatures(map[string]bool{"ssh": true, "brandnew": true}); err == nil || !strings.Contains(err.Error(), "brandnew") {
		t.Errorf("with a new feature: %v; want an error that names it", err)
	}

	off := strings.Split(slotDisabledFeatures, ",")
	for name := range feature.Registered() {
		if slices.Contains(slotFeatures, name) == slices.Contains(off, name) {
			t.Errorf("feature %q must be either in slotFeatures or turned off", name)
		}
	}
	for _, name := range slotFeatures {
		want := beCLI != nil || !slices.Contains(cliFeatures, name)
		if got := feature.IsRegistered(name); got != want {
			t.Errorf("feature %q of slotFeatures: registered is %v; want %v", name, got, want)
		}
	}

	// An extension that belongs to no feature would escape the check.
	for ext := range ipnext.Extensions() {
		if !feature.IsRegistered(ext.Name()) {
			t.Errorf("extension %q isn't a registered feature", ext.Name())
		}
	}

	// So would these, which are part of tailscaled, tailscale or both, and
	// don't register themselves.
	others := []string{
		"advertiseexitnode", "advertiseroutes", "bakedroots", "cachenetmap",
		"cli", "cliconndiag", "clientmetrics", "cloud", "colorable",
		"completion", "completion_scripts", "dbus", "debug", "debugeventbus",
		"desktop_sessions", // Windows only
		"dns",
		"drive", // needs shares, which only the host's owner can add
		"flashappliance", "gro", "health", "hujsonconf", "ipnbus", "iptables",
		"listenrawdisco", "logtail", "nattraversal", "netstack",
		"networkmanager", "osrouter", "outboundproxy", "peerapiclient",
		"peerapiserver", "qrcodes", "resolved", "serve", "synology", "systray",
		"udptransport", "unixsocketidentity", "useexitnode", "usermetrics",
		"useroutes", "webbrowser", "webclient",
	}
	for tag := range featuretags.Features {
		name := string(tag)
		if !slices.Contains(slices.Concat(slotFeatures, off, others), name) {
			t.Errorf("feature %q (%s) is new; see slotFeatures", name, featuretags.Features[tag].Desc)
		}
	}
}
