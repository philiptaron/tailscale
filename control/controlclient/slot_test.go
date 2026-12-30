// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/tstest/integration/testcontrol"
)

// TestNoiseRedirect checks that [HookCheckRedirect] also covers requests over
// Noise. The control server can redirect those too, and that takes them to any
// address that this host reaches.
func TestNoiseRedirect(t *testing.T) {
	errRefused := errors.New("refused by the test")
	for _, name := range []string{"without-hook", "with-hook"} {
		t.Run(name, func(t *testing.T) {
			hook := name == "with-hook"
			if hook {
				t.Cleanup(HookCheckRedirect.SetForTest(func(*http.Request, []*http.Request) error { return errRefused }))
			}
			var requests atomic.Int32
			service := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
			}))
			service.Config.Protocols = new(http.Protocols)
			service.Config.Protocols.SetUnencryptedHTTP2(true)
			service.Start()
			defer service.Close()

			control := new(testcontrol.Server)
			const path = "/machine/ssh/test" // which is where the test server lets us answer
			control.SetMachineSSHHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, service.URL, http.StatusTemporaryRedirect)
			}))
			c := newDirectForTestControl(t, control)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			if _, err := c.TryLogin(ctx, LoginEphemeral); err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequestWithContext(ctx, "POST", "https://unused"+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := c.DoNoiseRequest(req)
			if err == nil {
				res.Body.Close()
			}
			if hook && !errors.Is(err, errRefused) || !hook && err != nil {
				t.Errorf("the request returned %v", err)
			}
			if got, want := requests.Load() > 0, !hook; got != want {
				t.Errorf("the other service got a request: %v; want %v", got, want)
			}
		})
	}
}
