// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/peterbourgon/ff/v3/ffcli"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/cmd/tailscale/tsdnsjsonv0"
	"tailscale.com/net/tsaddr"
)

// slotDNSUse is what an extra slot's tailscaled uses of the DNS settings that its
// tailnet sent.
type slotDNSUse struct {
	Domains []string // in which the tailnet has all names
	NotUsed []string // other settings, with the reasons
}

// addSlotDNSUse makes "dns status" begin with what the slot uses. All else that it
// shows is what the tailnet sent.
func addSlotDNSUse(root *ffcli.Command, slot tsaddr.Slot) {
	walkCommands(root, func(w cmdWalk) bool {
		if w.Path() != "tailscale dns status" {
			return true
		}
		status := *w.Command // because the original is a global variable
		status.Exec = func(ctx context.Context, args []string) error {
			use, err := getSlotDNSUse(ctx)
			if err != nil {
				return err
			}
			if !dnsStatusArgs.json {
				printf("%s", formatSlotDNSUse(slot, use))
				return w.Exec(ctx, args)
			}
			var out bytes.Buffer
			stdout := Stdout
			Stdout = &out
			err = w.Exec(ctx, args)
			Stdout = stdout
			if err != nil {
				return err
			}
			data := struct {
				tsdnsjsonv0.StatusResponse
				Slot *slotDNSUse
			}{Slot: use}
			if err := json.Unmarshal(out.Bytes(), &data.StatusResponse); err != nil {
				return err
			}
			j, err := json.MarshalIndent(data, "", "  ")
			if err != nil {
				return err
			}
			printf("%s\n", j)
			return nil
		}
		dns := w.parents[len(w.parents)-1] // a copy, by refuseInSlot
		dns.Subcommands = slices.Clone(dns.Subcommands)
		dns.Subcommands[slices.Index(dns.Subcommands, w.Command)] = &status
		return false
	})
}

func getSlotDNSUse(ctx context.Context) (*slotDNSUse, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "http://"+apitype.LocalAPIHost+"/localapi/v0/slot-dns", nil)
	if err != nil {
		return nil, err
	}
	res, err := localClient.DoLocalRequest(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("asking which DNS settings are used: %s", res.Status)
	}
	use := new(slotDNSUse)
	return use, json.NewDecoder(res.Body).Decode(use)
}

func formatSlotDNSUse(slot tsaddr.Slot, use *slotDNSUse) string {
	list := func(values []string) string { return cmp.Or(strings.Join(values, "\n  - "), "(none)") }
	return fmt.Sprintf(`
=== What slot %d uses ===

The settings further down are those that the tailnet sent. This host only uses
them for names in these domains:
  - %s

It doesn't use:
  - %s
`, slot, list(use.Domains), list(use.NotUsed))
}
