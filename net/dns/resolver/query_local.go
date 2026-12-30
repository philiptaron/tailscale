// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package resolver

import (
	"net"

	"tailscale.com/feature"
	"tailscale.com/feature/buildfeatures"
)

// QueryLocal resolves bs against only the local zone (Hosts, SubdomainHosts, and
// LocalDomains), without forwarding to upstream resolvers. It returns
// (nil, false, nil) if the query is not answered locally.
//
// It is in tsdns.go since Tailscale 1.107.
func (r *Resolver) QueryLocal(bs []byte, family string) (*Response, bool, error) {
	if !buildfeatures.HasDNS {
		return nil, false, feature.ErrUnavailable
	}
	select {
	case <-r.closed:
		return nil, false, net.ErrClosed
	default:
	}

	out, err := r.respond(bs)
	if err == errNotOurName {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	out = checkResponseSizeAndSetTC(out, bs, family, r.logf)
	return &Response{Bs: out}, true, nil
}
