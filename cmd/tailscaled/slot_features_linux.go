// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"fmt"
	"slices"
	"strings"

	"tailscale.com/feature"
)

// slotFeatures are the features that an extra slot may run with. Each was
// reviewed for what its tailnet's control server and peers can do with it,
// because that tailnet may be one that the host's owner trusts less.
//
// These are left out:
//
//   - c2n lets the control server send requests to the node, for example to
//     update it or to dump its state.
//   - captiveportal lets the control server send HTTP requests into the LAN,
//     with any path, as it uses the addresses of DERP servers without checking
//     them. The main tailnet's tailscaled looks for captive portals anyway.
//   - clientupdate lets the control server update the whole host's Tailscale.
//   - conn25 lets the control server claim address ranges and rewrite DNS
//     answers.
//   - portlist tells the control server which programs listen on the host.
//   - remoteconfig lets the control server use all of the LocalAPI, if the
//     user has allowed that. It needs c2n, but shouldn't depend on it being off.
//
// A tailscaled built with the tag ts_include_cli is also the tailscale command,
// and then the features that only that uses are registered in both.
//
// To add a feature from a new release, first find out what it does when the
// control server or a peer asks, and what it changes on the host.
var slotFeatures = []string{
	"ace",
	"acme",
	"androidbin", // only on Android kernels
	"androiddns", // only on Android kernels
	"appconnectors",
	"aws",
	"awsparamstore", // only "tailscale up" uses it
	"bird",          // needs --bird-socket
	"capture",
	"connreject",
	"debugportmapper",
	"dnsresolvecache",
	"doctor",
	"exitnodehealth",
	"favorites",
	"identityfederation", // only "tailscale up" uses it
	"kube",
	"linkspeed",
	"linuxdnsfight", // only with the stock DNS configurators
	"netlog",
	"oauthkey", // only "tailscale up" uses it
	"portmapper",
	"posture",     // the control server asks through c2n
	"relayserver", // needs a local setting
	"routecheck",
	"runtimemetrics",
	"sdnotify",
	"serviceclientprefs",
	"ssh", // needs a local setting
	"syslog",
	"syspolicy",
	"taildrop",
	"tailnetlock",
	"tap", // needs --tun=tap:, which useSlot refuses
	"tpm",
	"tundevstats",
	"useproxy",
	"wakeonlan", // peers with permission may ask, through PeerAPI
}

// checkSlotFeatures returns an error if any of the registered features isn't
// one of slotFeatures.
func checkSlotFeatures(registered map[string]bool) error {
	var bad []string
	for name := range registered {
		if !slices.Contains(slotFeatures, name) {
			bad = append(bad, name)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	slices.Sort(bad)
	off := slices.Concat(feature.EnvDisabled(), bad)
	slices.Sort(off)
	return fmt.Errorf("an extra slot can't run with these features: %s; turn them off with TS_DISABLE_FEATURE=%s in the environment",
		strings.Join(bad, ", "), strings.Join(slices.Compact(off), ","))
}
