// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/peterbourgon/ff/v3/ffcli"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/routecheck"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"
	"tailscale.com/types/ptr"
	"tailscale.com/types/views"
	"tailscale.com/util/must"
)

func TestMapAddrs(t *testing.T) {
	const slot tsaddr.Slot = 2
	for _, tt := range []struct{ tailnet, host string }{
		{"100.64.0.5", "240.64.0.5"},
		{"fd7a:115c:a1e0::5", "fd7a:115c:a202::5"},
		{"100.127.255.254:80", "240.127.255.254:80"},
		{"[fd7a:115c:a1e0:ab12::5]:80", "[fd7a:115c:a202:ab12::5]:80"},
		{"http://100.64.0.5:80/x", "http://240.64.0.5:80/x"},
		{"http://[fd7a:115c:a1e0::5]:80", "http://[fd7a:115c:a202::5]:80"},
		{"100.64.0.0/10", "240.64.0.0/10"},
		{"fd7a:115c:a1e0::/48", "fd7a:115c:a202::/48"},
		{"::ffff:100.64.0.5", "::ffff:240.64.0.5"},
		{"--assert=100.64.0.5", "--assert=240.64.0.5"},
		{"me@100.64.0.5", "me@240.64.0.5"},
		{"[fd7a:115c:a1e0::5]:", "[fd7a:115c:a202::5]:"},
		{"no reply from 100.64.0.5.", "no reply from 240.64.0.5."},
		{"dial 100.64.0.5: refused", "dial 240.64.0.5: refused"},
		{"dial fd7a:115c:a1e0::5: refused", "dial fd7a:115c:a202::5: refused"},
		{"100.64.0.5, fd7a:115c:a1e0::5 (100.64.0.6)", "240.64.0.5, fd7a:115c:a202::5 (240.64.0.6)"},
	} {
		if got := mapAddrs(tt.tailnet, slot.ToHost); got != tt.host {
			t.Errorf("%q on the host = %q; want %q", tt.tailnet, got, tt.host)
		}
		if got := mapAddrs(tt.host, slot.FromHost); got != tt.tailnet {
			t.Errorf("%q in the tailnet = %q; want %q", tt.host, got, tt.tailnet)
		}
	}
	for _, s := range []string{
		"",
		"100.0.0.0/8",
		"100.128.0.1",
		"192.168.0.1:41641",
		"10.0.0.0/8",
		"0.0.0.0/0",
		"::/0",
		"fd7a:115c::/32",
		"fd7a:115c:a1e1::5",
		"240.0.0.5", // slot 1
		"100.64.0.300",
		"100.64.0.5.example.com",
		"5.0.64.100.in-addr.arpa",
		"100.64.0.5-host",
		"ip100.64.0.5",
		"v1.100.64.0.5",
		"host.100.64.0.5",
		"host-100.64.0.5",
		"1.100.64.0",
		"nodekey:fd7a115ca1e0",
	} {
		if got := mapAddrs(s, slot.ToHost); got != s {
			t.Errorf("%q on the host = %q; want no change", s, got)
		}
	}
}

// slotTestAnswers has an answer for each path in [slotAnswers]. The function addr
// is applied to all of the addresses that belong to the tailnet.
func slotTestAnswers(addr func(string) string) map[string]any {
	ip := func(s string) netip.Addr { return netip.MustParseAddr(addr(s)) }
	prefix := func(s string) netip.Prefix {
		a, bits, _ := strings.Cut(s, "/")
		return netip.MustParsePrefix(addr(a) + "/" + bits)
	}
	resolver := func(s string) *dnstype.Resolver { return &dnstype.Resolver{Addr: s} }

	self, self6 := "100.64.0.3", "fd7a:115c:a1e0::3"
	peer, peer6 := "100.64.0.5", "fd7a:115c:a1e0::5"
	const provider = "100.64.9.9:41641" // It gives out addresses like the tailnet's.
	allowed := []netip.Prefix{prefix(peer + "/32"), prefix(peer6 + "/128"), prefix("192.168.7.0/24"), prefix("fd00:7::/64")}
	node := &tailcfg.Node{
		ID:            5,
		Name:          "peer.work.ts.net.",
		ComputedName:  "peer",
		Addresses:     allowed[:2],
		AllowedIPs:    allowed,
		PrimaryRoutes: allowed[2:],
		Endpoints:     []netip.AddrPort{netip.MustParseAddrPort(provider)},
		Hostinfo:      (&tailcfg.Hostinfo{RoutableIPs: allowed[2:]}).View(),
		User:          1,
	}
	user := tailcfg.UserProfile{ID: 1, LoginName: "user@work.example"}
	peerAPI := []string{"http://" + addr(peer) + ":5555", "http://[" + addr(peer6) + "]:5555"}

	return map[string]any{
		"status": &ipnstate.Status{
			BackendState:   "Running",
			TUN:            true,
			TailscaleIPs:   []netip.Addr{ip(self), ip(self6)},
			AuthURL:        "https://100.64.9.9/a/1",
			Health:         []string{"can't reach " + addr(peer) + " or " + addr(peer6)},
			MagicDNSSuffix: "work.ts.net",
			CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "work.ts.net", MagicDNSEnabled: true},
			ExtraRecords:   []tailcfg.DNSRecord{{Name: "x.work.ts.net", Value: addr(peer)}},
			Self: &ipnstate.PeerStatus{
				DNSName:      "self.work.ts.net.",
				HostName:     "self",
				UserID:       1,
				TailscaleIPs: []netip.Addr{ip(self), ip(self6)},
				Addrs:        []string{provider},
			},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{testPeerKey: {
				ID:             "stable5",
				DNSName:        "peer.work.ts.net.",
				HostName:       "peer",
				UserID:         1,
				PublicKey:      testPeerKey,
				Online:         true,
				Active:         true,
				TaildropTarget: ipnstate.TaildropTargetAvailable,
				TailscaleIPs:   []netip.Addr{ip(peer), ip(peer6)},
				AllowedIPs:     ptr.To(views.SliceOf(allowed)),
				PrimaryRoutes:  ptr.To(views.SliceOf(allowed[2:])),
				CurAddr:        provider,
				Addrs:          []string{provider},
				PeerRelay:      provider + ":vni:1",
				PeerAPIURL:     peerAPI,
			}},
			User: map[tailcfg.UserID]tailcfg.UserProfile{1: user},
		},
		"whois":        &apitype.WhoIsResponse{Node: node, UserProfile: &user},
		"peer-by-id":   node,
		"file-targets": []apitype.FileTarget{{Node: node, PeerAPIURL: peerAPI[0]}, {Node: node, PeerAPIURL: peerAPI[1]}},
		"ping": &ipnstate.PingResult{
			IP: addr(peer), NodeIP: addr(peer), NodeName: "peer", Endpoint: provider, PeerRelay: provider,
			PeerAPIURL: peerAPI[0], PeerAPIPort: 5555, LatencySeconds: 0.1,
		},
		"services": map[tailcfg.ServiceName]tailcfg.ServiceDetails{
			"svc:db": {Name: "svc:db", Addrs: []netip.Addr{ip("100.100.7.7"), ip("fd7a:115c:a1e0::707")}},
		},
		"tka/status": &ipnstate.TailnetLockStatus{
			Enabled:       true,
			VisiblePeers:  []*ipnstate.TKAPeer{{Name: "peer", TailscaleIPs: []netip.Addr{ip(peer), ip(peer6)}}},
			FilteredPeers: []*ipnstate.TKAPeer{{Name: "other", TailscaleIPs: []netip.Addr{ip("100.64.0.6")}}},
		},
		"routecheck": &routecheck.Report{Reachable: routecheck.NodeSet{5: {ID: 5, Name: node.Name, Addr: ip(peer), Routes: allowed[2:]}}},
		"dns-config": &tailcfg.DNSConfig{
			Resolvers:   []*dnstype.Resolver{resolver(addr(peer)), resolver("192.168.7.1:53"), resolver(peerAPI[1] + "/dns-query")},
			Routes:      map[string][]*dnstype.Resolver{"corp.example": {resolver(addr(peer6))}},
			Nameservers: []netip.Addr{ip("100.100.100.100"), ip("9.9.9.9")},
			ExtraRecords: []tailcfg.DNSRecord{
				{Name: "a.work.ts.net", Value: addr(peer)},
				{Name: "b.work.ts.net", Value: "192.168.7.9"},
			},
		},
		"slot-dns": &slotDNSUse{
			Domains: []string{"work.ts.net", "corp.example"},
			NotUsed: []string{"DNS server " + addr(self) + " for corp.example (it is this host)"},
		},
		"dns-osconfig": &apitype.DNSOSConfig{Nameservers: []string{addr("100.100.100.100")}, MatchDomains: []string{"work.ts.net"}},
		"dns-query":    &apitype.DNSQueryResponse{Bytes: testDNSAnswer, Resolvers: []*dnstype.Resolver{resolver(addr(peer))}},
	}
}

var testPeerKey = key.NewNode().Public()

// testDNSAnswer says that a.example doesn't exist.
var testDNSAnswer = must.Get((&dnsmessage.Message{Header: dnsmessage.Header{Response: true, RCode: dnsmessage.RCodeNameError}}).Pack())

func sameAddr(s string) string { return s }

func hostAddr(slot tsaddr.Slot) func(string) string {
	return func(s string) string { return slot.ToHost(netip.MustParseAddr(s)).String() }
}

func TestSlotAnswers(t *testing.T) {
	restoreAfterSlot(t)
	sent, want := slotTestAnswers(sameAddr), slotTestAnswers(hostAddr(3))
	if got, want := slices.Sorted(maps.Keys(sent)), slices.Sorted(maps.Keys(slotAnswers)); !slices.Equal(got, want) {
		t.Fatalf("the test has answers from %v; want %v", got, want)
	}
	fakeTailscaled(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(sent[strings.TrimPrefix(r.URL.Path, "/localapi/v0/")])
	})
	useSlot(newRootCmd(), 3)
	for p := range slotAnswers {
		req, err := http.NewRequest("GET", "http://"+apitype.LocalAPIHost+"/localapi/v0/"+p, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := localClient.DoLocalRequest(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var got, wantJSON any
		if err := json.NewDecoder(res.Body).Decode(&got); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		j, err := json.Marshal(want[p])
		if err != nil {
			t.Fatal(err)
		}
		json.Unmarshal(j, &wantJSON)
		if !reflect.DeepEqual(got, wantJSON) {
			g, _ := json.Marshal(got)
			w, _ := json.Marshal(wantJSON)
			t.Errorf("%s:\n got %s\nwant %s", p, g, w)
		}
	}
}

// TestSlotAnswersReviewed fails if commands use a LocalAPI path that nobody has
// checked for addresses in the tailnet.
func TestSlotAnswersReviewed(t *testing.T) {
	noAddrs := []string{
		"bugreport", "cert", "cert-domains", "cert-status", "check-ip-forwarding", "check-so-mark-in-use",
		"check-udp-gro-forwarding", "disconnect-control", "id-token", "login-interactive", "logout", "metrics",
		"profiles/", "profiles/current", "query-feature", "reload-config", "resume-ipn-bus", "set-expiry-sooner",
		"set-dns", "set-udp-gro-forwarding", "set-use-exit-node-enabled", "shutdown", "start", "suggest-exit-node",
		"tka/affected-sigs", "tka/cosign-recovery-aum", "tka/disable", "tka/force-local-disable",
		"tka/generate-recovery-aum", "tka/init", "tka/log", "tka/modify", "tka/sign", "tka/submit-recovery-aum",
		"tka/verify-deeplink", "tka/wrap-preauth-key", "update/check", "update/progress", "upload-client-metrics",
		"user-profile", "usermetrics",
	}
	settings := []string{ // What's in them is for this host.
		"check-prefs", "drive/fileserver-address", "drive/shares", "pins", "policy/", "prefs", "prefs/service-clients", "serve-config",
	}
	other := []string{
		"dial",                                                                                     // It only has addresses in headers.
		"derpmap",                                                                                  // DERP servers aren't in the tailnet.
		"file-put/",                                                                                // The user's own files.
		"files/",                                                                                   //
		"appc-route-info",                                                                          // Only for app connectors, which an extra slot can't be.
		"watch-ipn-bus",                                                                            // Commands wait for changes there, and get the addresses from "status".
		"debug", "component-debug-logging", "dev-set-state-store", "goroutines", "logtap", "pprof", // Only for "tailscale debug".
	}
	known := slices.Concat(slices.Collect(maps.Keys(slotAnswers)), noAddrs, settings, other)
	continued := []string{ // Commands put a name, an ID or a query after them.
		"cert/", "cert-status/", "file-put/", "files/", "policy/", "profiles/", "status",
	}
	anyPath := []string{
		"debug.go",      // "tailscale debug localapi"
		"slot_addrs.go", // what this tests
		"web.go",        // The paths are those of the web interface, with /local/v0/, which this checks, too.
	}

	// The second group is there if a command adds something to the path.
	call := regexp.MustCompile("/local(?:api)?/v0/([\\w/-]*)(%|[\"`]\\s*\\+)?|/localapi[\"`]\\s*\\+")
	var files []string
	for _, pattern := range []string{"*.go", "../../../client/local/*.go", "../../../client/systray/*.go", "../../../client/web/*.go"} {
		m, err := filepath.Glob(pattern)
		if err != nil || len(m) == 0 {
			t.Fatalf("%s: %v, %v", pattern, m, err)
		}
		files = append(files, m...)
	}
	seen := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range call.FindAllSubmatch(src, -1) {
			p := string(m[1])
			if p == "" {
				if !slices.Contains(anyPath, path.Base(f)) {
					t.Errorf("%s has %q; this test can't check which LocalAPI paths it uses", path.Base(f), m[0])
				}
				continue
			}
			if len(m[2]) > 0 && !slices.Contains(continued, p) {
				t.Errorf("%s adds something to the LocalAPI path %q, which this test can't check", path.Base(f), p)
			}
			seen[p] = true
			if !slices.Contains(known, p) && !slices.Contains(known, strings.TrimSuffix(p, "/")) && !strings.HasPrefix(p, "debug-") {
				t.Errorf("%s uses the LocalAPI path %q; if its answer can have addresses in the tailnet, add it to slotAnswers", path.Base(f), p)
			}
		}
	}
	if len(seen) < 50 {
		t.Errorf("found only %d paths", len(seen))
	}
}

// newSlotRunner returns a function that runs commands with [slotTestAnswers]. It
// returns their output, and the requests to tailscaled.
func newSlotRunner(t *testing.T) (run func(slot, cmd string) (output, reqs string)) {
	t.Helper()
	answers := slotTestAnswers(sameAddr)
	var requests bytes.Buffer
	argsFor := fakeTailscaled(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/localapi/v0/watch-ipn-bus" { // which is concurrent with others
			fmt.Fprintln(&requests, r.Method, r.URL.Path, r.URL.Query())
		}
		switch p := strings.TrimPrefix(r.URL.Path, "/localapi/v0/"); p {
		case "prefs":
			json.NewEncoder(w).Encode(ipn.NewPrefs())
		case "serve-config":
			json.NewEncoder(w).Encode(&ipn.ServeConfig{TCP: map[uint16]*ipn.TCPPortHandler{2222: {TCPForward: "100.64.9.9:22"}}})
		case "ping", "whois":
			if q := r.URL.String(); strings.Contains(q, "100.64.0.99") {
				http.Error(w, "no device has 100.64.0.99", http.StatusNotFound)
				return
			}
			fallthrough
		default:
			if a, ok := answers[p]; ok {
				json.NewEncoder(w).Encode(a)
			}
		}
	})
	flags := log.Flags()
	t.Cleanup(func() { log.SetFlags(flags) })
	return func(slot, cmd string) (output, reqs string) {
		t.Helper()
		restoreAfterSlot(t)
		freshCommands()
		var out bytes.Buffer
		Stdout, Stderr = &out, &out
		log.SetOutput(&out)
		log.SetFlags(0) // no time
		requests.Reset()
		err := RunWithContext(t.Context(), argsFor(slot, cmd))
		s := regexp.MustCompile(` +`).ReplaceAllString(out.String(), " ") // They align columns.
		s = strings.ReplaceAll(s, "--slot=1 ", "")
		return fmt.Sprintf("%serror: %v\n", s, err), requests.String()
	}
}

// slot1Addrs replaces the tailnet's addresses in slotTestAnswers by those on the
// host.
var slot1Addrs = strings.NewReplacer("100.64.0.", "240.0.0.", "100.100.", "240.36.", "fd7a:115c:a1e0:", "fd7a:115c:a201:")

// TestSlotAddrsInCommands compares commands about the main tailnet to the same
// ones about slot 1, for a device that has the same addresses in both tailnets.
func TestSlotAddrsInCommands(t *testing.T) {
	run := newSlotRunner(t)
	notes := filepath.Join(t.TempDir(), "notes")
	if err := os.WriteFile(notes, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{
		"status",
		"status --json",
		"ip",
		"ip -6",
		"ip peer",
		"ip 100.64.0.5",
		"ip fd7a:115c:a1e0::5",
		"ip 100.100.7.7", // a service
		"ip 100.64.0.99",
		"ip --assert=100.64.0.3",
		"ip --assert=100.64.0.99",
		"ping --c=1 peer",
		"ping --c=1 --verbose peer",
		"ping --c=1 100.64.0.5",
		"ping --c=1 fd7a:115c:a1e0::5",
		"ping --c=1 --peerapi 100.64.0.5",
		"ping --c=1 100.64.0.99",
		"ping self",
		"whois 100.64.0.5",
		"whois 100.64.0.5:80",
		"whois --json [fd7a:115c:a1e0::5]:80",
		"whois 100.64.0.99",
		"whoami",
		"file cp --targets",
		"file cp " + notes + " peer:",
		"file cp " + notes + " 100.64.0.5:",
		"file cp " + notes + " [fd7a:115c:a1e0::5]:",
		"serve status",
		"dns query a.example",
		"lock status",
		"lock status --json",
		"service list",
		"routecheck",
	} {
		t.Run(cmd, func(t *testing.T) {
			tailnet, wantReqs := run("0", cmd)
			if localClient.Transport != nil {
				t.Error("the main tailnet's commands use a transport of their own")
			}
			got, reqs := run("1", slot1Addrs.Replace(cmd))
			if want := slot1Addrs.Replace(tailnet); got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
			if got2, reqs2 := run("1", cmd); got2 != got || reqs2 != reqs {
				t.Errorf("with the tailnet's own addresses, got:\n%s%s\nwant:\n%s%s", got2, reqs2, got, reqs)
			}
			if reqs != wantReqs {
				t.Errorf("tailscaled got requests:\n%s\nwant:\n%s", reqs, wantReqs)
			}
			if t.Failed() || testing.Verbose() {
				t.Logf("in the main tailnet:\n%s", tailnet)
			}
		})
	}
}

// TestSlotDebug checks that "debug" shows what tailscaled itself sees, and says so.
func TestSlotDebug(t *testing.T) {
	const status = `{"TailscaleIPs":["100.64.0.3"]}`
	argsFor := fakeTailscaled(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, status) })
	for _, tt := range []struct{ slot, cmd string }{
		{"0", "debug localapi status"},
		{"1", "debug localapi status"},
		{"1", "DEBUG localapi status"},
	} {
		restoreAfterSlot(t)
		freshCommands()
		var out bytes.Buffer
		Stdout = &out
		if err := RunWithContext(t.Context(), argsFor(tt.slot, tt.cmd)); err != nil || out.String() != status {
			t.Errorf("slot %s: %s printed %q, %v; want %q", tt.slot, tt.cmd, &out, err, status)
		}

		root := newRootCmd()
		if _, err := applySlot(root, argsFor(tt.slot, tt.cmd)); err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(root.Subcommands, func(c *ffcli.Command) bool { return c.Name == "debug" })
		if got, want := strings.Contains(root.Subcommands[i].LongHelp, "--slot"), tt.slot == "1"; got != want {
			t.Errorf("slot %s: the help of %q mentions slots: %v; want %v", tt.slot, tt.cmd, got, want)
		}
	}
}

// TestSlotDNSStatus checks that "dns status" says what a slot uses, and that the
// rest is as for the main tailnet.
func TestSlotDNSStatus(t *testing.T) {
	run := newSlotRunner(t)
	for _, cmd := range []string{"dns status", "dns status --all"} {
		const use = `
=== What slot 1 uses ===

The settings further down are those that the tailnet sent. This host only uses
them for names in these domains:
 - work.ts.net
 - corp.example

It doesn't use:
 - DNS server 240.0.0.3 for corp.example (it is this host)
`
		main, _ := run("0", cmd)
		if got, _ := run("1", cmd); got != use+slot1Addrs.Replace(main) || !strings.HasSuffix(got, "error: <nil>\n") {
			t.Errorf("%s printed:\n%s\nwant:\n%s\nand:\n%s", cmd, got, use, main)
		}
	}

	parse := func(slot string) map[string]any {
		t.Helper()
		out, _ := run(slot, "dns status --json")
		j, ok := strings.CutSuffix(out, "error: <nil>\n")
		var m map[string]any
		if err := json.Unmarshal([]byte(j), &m); err != nil || !ok {
			t.Fatalf("slot %s: %v\n%s", slot, err, out)
		}
		return m
	}
	got, want := parse("1"), parse("0")
	use, _ := json.Marshal(got["Slot"])
	if want := `{"Domains":["work.ts.net","corp.example"],"NotUsed":["DNS server 240.0.0.3 for corp.example (it is this host)"]}`; string(use) != want {
		t.Errorf("slot 1 uses %s; want %s", use, want)
	}
	delete(got, "Slot")
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	if string(g) != slot1Addrs.Replace(string(w)) {
		t.Errorf("got:\n%s\nwant:\n%s", g, slot1Addrs.Replace(string(w)))
	}
}

func TestUseSlotAddrs(t *testing.T) {
	restoreAfterSlot(t)
	for _, tt := range []struct{ args, want string }{
		{"", ""},
		{"ip", "ip"},
		{"IP --assert 100.64.0.5", "IP --assert 240.0.0.5"},
		{"nc 100.64.0.5 22", "nc 240.0.0.5 22"},
		{"nc FD7A:115C:A1E0:AB12::5 22", "nc fd7a:115c:a201:ab12::5 22"},
		{"nc 240.0.0.5 22", "nc 240.0.0.5 22"},
		{"nc 192.168.7.1 22", "nc 192.168.7.1 22"},
		{"ssh", "ssh"},
		{"ssh 100.64.0.5", "ssh 240.0.0.5"},
		{"ssh me@fd7a:115c:a1e0::5 ping 100.64.0.6", "ssh me@fd7a:115c:a201::5 ping 100.64.0.6"},
		{"file cp 100.64.0.5 100.64.0.6:", "file cp 100.64.0.5 240.0.0.6:"},
		{"file cp x [fd7a:115c:a1e0::5]:", "file cp x [fd7a:115c:a201::5]:"},
		{"file get 100.64.0.5", "file get 100.64.0.5"},
		{"serve --tcp=80 tcp://100.64.0.5:80", "serve --tcp=80 tcp://100.64.0.5:80"},
		{"--json-docs", "--json-docs"},
	} {
		args := strings.Fields(tt.args)
		useSlotAddrs(newRootCmd(), 1, args)
		if got := strings.Join(args, " "); got != tt.want {
			t.Errorf("%q became %q; want %q", tt.args, got, tt.want)
		}
	}
}

// TestSlotRefusesMainAddrs checks what happens if a command has an address that the
// user didn't type, and that belongs to the main tailnet on this host.
func TestSlotRefusesMainAddrs(t *testing.T) {
	restoreAfterSlot(t)
	asked := 0
	fakeTailscaled(t, func(w http.ResponseWriter, r *http.Request) {
		asked++
		io.WriteString(w, "{}")
	})
	useSlot(newRootCmd(), 3)
	for _, tt := range []struct{ main, slot string }{
		{"100.64.0.5", "240.128.0.5"},
		{"fd7a:115c:a1e0::5", "fd7a:115c:a203::5"},
	} {
		for _, addr := range []string{tt.main, netip.AddrPortFrom(netip.MustParseAddr(tt.main), 80).String()} {
			_, err := localClient.WhoIs(t.Context(), addr)
			if want := addr + " is in the main tailnet on this host, not in slot 3"; err == nil || err.Error() != want {
				t.Errorf("whois %s: the error is %v; want %s", addr, err, want)
			}
		}
		_, err := localClient.Ping(t.Context(), netip.MustParseAddr(tt.main), tailcfg.PingDisco)
		if want := tt.main + " is in the main tailnet on this host, not in slot 3"; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ping %s: the error is %v; want %s", tt.main, err, want)
		}
		if asked != 0 {
			t.Errorf("tailscaled was asked about %s", tt.main)
		}

		_, err1 := localClient.WhoIs(t.Context(), tt.slot)
		_, err2 := localClient.Ping(t.Context(), netip.MustParseAddr(tt.slot), tailcfg.PingDisco)
		if err1 != nil || err2 != nil || asked != 2 {
			t.Errorf("whois and ping %s: %v, %v, %d requests; want 2", tt.slot, err1, err2, asked)
		}
		asked = 0
	}
}

// TestSlotDial checks what "nc" uses, and with it the ProxyCommand of "ssh".
func TestSlotDial(t *testing.T) {
	restoreAfterSlot(t)
	var asked string
	fakeTailscaled(t, func(w http.ResponseWriter, r *http.Request) {
		asked = r.Header.Get("Dial-Host")
		switch r.Header.Get("Dial-Port") {
		case "1": // The command has to connect by itself.
			w.Header().Set("Dial-Self", "true")
			w.Header().Set("Dial-Addr", net.JoinHostPort(asked, "1"))
		case "2":
			http.Error(w, "dial failure: "+asked+": refused", http.StatusBadGateway)
		case "3":
			w.Header().Set("Upgrade", "ts-dial")
			w.Header().Set("Connection", "upgrade")
			w.WriteHeader(http.StatusSwitchingProtocols)
			c, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			io.Copy(c, rw)
		}
	})
	useSlot(newRootCmd(), 3)

	for _, tt := range []struct{ host, tailnet string }{
		{"240.128.0.5", "100.64.0.5"},
		{"fd7a:115c:a203::5", "fd7a:115c:a1e0::5"},
		{"peer.work.ts.net", "peer.work.ts.net"},
		{"192.168.7.1", "192.168.7.1"},
	} {
		req, err := http.NewRequest("POST", "http://"+apitype.LocalAPIHost+"/localapi/v0/dial", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = http.Header{"Dial-Host": {tt.host}, "Dial-Port": {"1"}}
		res, err := localClient.DoLocalRequest(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if got, want := res.Header.Get("Dial-Addr"), net.JoinHostPort(tt.host, "1"); got != want {
			t.Errorf("%s: the command is told to connect to %s; want %s", tt.host, got, want)
		}
		if asked != tt.tailnet {
			t.Errorf("%s: tailscaled was asked for %s; want %s", tt.host, asked, tt.tailnet)
		}

		if _, err := localClient.UserDial(t.Context(), "tcp", tt.host, 2); err == nil || !strings.Contains(err.Error(), "dial failure: "+tt.host+": refused") {
			t.Errorf("%s: the error is %v", tt.host, err)
		}

		c, err := localClient.UserDial(t.Context(), "tcp", tt.host, 3)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		const msg = "from 100.64.0.5"
		got := make([]byte, len(msg))
		if _, err := io.WriteString(c, msg); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, got); err != nil || string(got) != msg {
			t.Errorf("%s: the connection has %q, %v; want %q", tt.host, got, err, msg)
		}
	}
}
