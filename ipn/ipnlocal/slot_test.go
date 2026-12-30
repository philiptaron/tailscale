// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
)

func TestRefusePeerAPIDNS(t *testing.T) {
	if !buildfeatures.HasDNS {
		t.Skip("built without DNS support")
	}
	h := &peerAPIHandler{
		ps:         &peerAPIServer{b: newTestLocalBackend(t), resolver: &fakeResolver{build: func(*dnsmessage.Builder) {}}},
		isSelf:     true, // Peers of the same user may ask.
		remoteAddr: netip.MustParseAddrPort("100.64.1.2:12345"),
		selfNode:   new(tailcfg.Node).View(),
		peerNode:   new(tailcfg.Node).View(),
	}
	for _, tt := range []struct {
		refuse bool
		want   int
	}{
		{false, http.StatusOK},
		{true, http.StatusForbidden},
	} {
		tstest.Replace(t, &RefusePeerAPIDNS, tt.refuse)
		w := httptest.NewRecorder()
		h.handleDNSQuery(w, httptest.NewRequest("GET", "/dns-query?q=example.com.", nil))
		if w.Code != tt.want {
			t.Errorf("with RefusePeerAPIDNS = %v, the status is %d; want %d", tt.refuse, w.Code, tt.want)
		}
	}
}
