// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/peterbourgon/ff/v3/ffcli"
	"tailscale.com/net/tsaddr"
	"tailscale.com/safesocket"
)

// The tailscaled of an extra slot only knows the addresses that its tailnet uses.
// On this host, those lead to the main tailnet. So commands talk to it through
// slotTransport, which makes them see the addresses that work here.

// useSlotAddrs prepares for the addresses in the command line args. It changes
// those that the tailnet uses, which is how the admin console and other devices
// show them. With --slot, they can't mean anything else.
func useSlotAddrs(root *ffcli.Command, slot tsaddr.Slot, args []string) {
	i := slices.IndexFunc(args, func(arg string) bool { return !strings.HasPrefix(arg, "-") })
	if i < 0 {
		return
	}
	name, args := strings.ToLower(args[i]), args[i+1:]
	var devices []string // the part of args that has devices, not files or commands
	switch name {
	case "ip", "nc", "ping", "whois":
		devices = args
	case "ssh":
		devices = args[:min(1, len(args))] // The rest is for the other device.
	case "file":
		if len(args) > 0 && strings.HasSuffix(args[len(args)-1], ":") {
			devices = args[len(args)-1:]
		}
	case "debug":
		// Its commands are about what tailscaled itself sees.
		localClient.Transport = nil
		for _, c := range root.Subcommands {
			if c.Name == name {
				c.LongHelp += "\n\nWith --slot, it uses the addresses that the slot's tailnet does. On this host, those lead to the main tailnet."
			}
		}
	}
	for i := range devices {
		devices[i] = mapAddrs(devices[i], slot.ToHost)
	}
}

// slotAnswers has the LocalAPI paths whose answers can contain addresses in the
// tailnet. With each are the JSON fields that contain other addresses, or URLs
// from the control server. Those stay as they are, even in Tailscale's range,
// which internet providers use too.
//
// TestSlotAnswers has the paths that aren't here, and why.
var slotAnswers = map[string][]string{
	"dns-config":   nil,
	"dns-osconfig": nil,
	"dns-query":    nil, // tailscaled itself does this for the DNS message in it.
	"file-targets": {"Endpoints"},
	"peer-by-id":   {"Endpoints"},
	"ping":         {"Endpoint", "PeerRelay"},
	"routecheck":   nil,
	"services":     nil,
	"slot-dns":     nil,
	"status":       {"Addrs", "AuthURL", "CurAddr", "PeerRelay"},
	"tka/status":   nil,
	"whois":        {"Endpoints"},
}

// slotTransport is the [http.RoundTripper] for the LocalAPI of an extra slot.
type slotTransport struct {
	slot tsaddr.Slot
	http.RoundTripper
}

func newSlotTransport(slot tsaddr.Slot, socket string) slotTransport {
	return slotTransport{slot, &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return safesocket.ConnectContext(ctx, socket)
		},
	}}
}

func (t slotTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	path := strings.TrimPrefix(req.URL.Path, "/localapi/v0/")
	req = req.Clone(req.Context())
	switch path {
	case "dial":
		req.Header.Set("Dial-Host", mapAddrs(req.Header.Get("Dial-Host"), t.slot.FromHost))
	case "ping", "whois":
		query := req.URL.Query()
		for _, vals := range query {
			for i, val := range vals {
				// useSlotAddrs has changed those that the user typed. So this
				// one is from the host, such as from its DNS servers.
				if mapAddrs(val, t.slot.ToHost) != val {
					return failedResponse(req, fmt.Sprintf("%s is in the main tailnet on this host, not in slot %d", val, t.slot))
				}
				vals[i] = mapAddrs(val, t.slot.FromHost)
			}
		}
		req.URL.RawQuery = query.Encode()
	}

	res, err := t.RoundTripper.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if addr := res.Header.Get("Dial-Addr"); addr != "" { // for the command to connect to
		res.Header.Set("Dial-Addr", mapAddrs(addr, t.slot.ToHost))
	}
	keep, ok := slotAnswers[path]
	failed := res.StatusCode >= 400
	if !ok && !failed {
		return res, nil
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		return nil, err
	}
	if failed {
		body = []byte(mapAddrs(string(body), t.slot.ToHost)) // a message
	} else if len(body) > 0 {
		if body, err = t.toHost(body, keep); err != nil {
			return nil, fmt.Errorf("answer from %s: %w", path, err)
		}
	}
	res.Body = io.NopCloser(bytes.NewReader(body))
	res.ContentLength = int64(len(body))
	res.Header.Del("Content-Length")
	return res, nil
}

// failedResponse returns an answer to req with an error message, as tailscaled
// would send it.
func failedResponse(req *http.Request, msg string) (*http.Response, error) {
	body, err := json.Marshal(map[string]string{"error": msg})
	if err != nil {
		return nil, err
	}
	return &http.Response{
		Status:     "400 Bad Request",
		StatusCode: http.StatusBadRequest,
		Header:     http.Header{},
		Body:       io.NopCloser(bytes.NewReader(body)),
		Request:    req,
	}, nil
}

// toHost returns a JSON value with the addresses that work on this host, except
// in the named fields.
func (t slotTransport) toHost(data []byte, keep []string) ([]byte, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var root any
	if err := d.Decode(&root); err != nil {
		return nil, err
	}
	var walk func(v any) any
	walk = func(v any) any {
		switch v := v.(type) {
		case string:
			return mapAddrs(v, t.slot.ToHost)
		case []any:
			for i := range v {
				v[i] = walk(v[i])
			}
		case map[string]any:
			for name, field := range v {
				if !slices.Contains(keep, name) {
					v[name] = walk(field)
				}
			}
		}
		return v
	}
	return json.Marshal(walk(root))
}

// mapAddrs applies f to the addresses in s, which can also be part of a prefix, a
// URL or a sentence.
func mapAddrs(s string, f func(netip.Addr) netip.Addr) string {
	var out strings.Builder
	rest := 0 // where the part of s starts that isn't in out
	for i, n := 0, 0; i < len(s); i += max(n, 1) {
		n = 0
		if i > 0 && (s[i-1] == '.' || s[i-1] == '-' || isAlphanumeric(s[i-1])) {
			continue // part of a name or of another number
		}
		var ip netip.Addr
		ip, n = cutAddr(s[i:])
		if !ip.IsValid() {
			continue
		}
		if after := strings.TrimLeft(s[i+n:], ".-"); after != "" && isAlphanumeric(after[0]) {
			continue
		}
		if mapped := f(ip); mapped != ip {
			out.WriteString(s[rest:i])
			out.WriteString(mapped.String())
			rest = i + n
		}
	}
	out.WriteString(s[rest:])
	return out.String()
}

// cutAddr returns the address that s starts with, and its length, if it may be
// that of a device in any tailnet or slot.
func cutAddr(s string) (ip netip.Addr, n int) {
	const ula = "fd7a:115c:"
	chars, end := "0123456789.", "."
	if len(s) > len(ula) && strings.EqualFold(s[:len(ula)], ula) {
		chars, end = "0123456789abcdefABCDEF:", ":"
	}
	addr := s[:len(s)-len(strings.TrimLeft(s, chars))]
	ip, err := netip.ParseAddr(addr)
	if err != nil { // The last character can end part of a sentence.
		addr = strings.TrimSuffix(addr, end)
		ip, _ = netip.ParseAddr(addr)
	}
	return ip, len(addr)
}
