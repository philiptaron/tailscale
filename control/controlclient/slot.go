// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlclient

import (
	"net/http"

	"tailscale.com/feature"
	"tailscale.com/tailcfg"
)

// An extra tailnet slot (see [tailscale.com/net/tsaddr.Slot]) may be for a tailnet
// that the host's owner trusts less than the main one. These hooks keep its
// control server from having this host make requests for it. They're unset in
// the main tailnet's tailscaled.

// HookFilterMapResponse, if set, changes each message about the network before
// anything uses it.
var HookFilterMapResponse feature.Hook[func(*tailcfg.MapResponse)]

// HookCheckRedirect, if set, is [http.Client.CheckRedirect] for requests to the
// control server.
var HookCheckRedirect feature.Hook[func(req *http.Request, via []*http.Request) error]
