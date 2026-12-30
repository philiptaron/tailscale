// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
	"tailscale.com/util/must"
)

func TestFilterMapResponse(t *testing.T) {
	good := []*tailcfg.DERPNode{
		{Name: "1a", HostName: "derp1.example.com", IPv4: "203.0.113.1", IPv6: "2001:db8::1"},
		{Name: "1b", HostName: "derp2.example.com"},
		{Name: "1c", HostName: "203.0.113.3", IPv4: "203.0.113.3", IPv6: "none", CertName: "sha256-raw:00", DERPPort: 8443},
		{Name: "1d", HostName: "2001:db8::4", IPv4: "none", IPv6: "2001:db8::4"},
	}
	nodes := slices.Clone(good)
	for _, n := range []*tailcfg.DERPNode{
		nil,
		{HostName: ""},
		{HostName: "example.com/path?"},
		{HostName: "example.com?a=b"},
		{HostName: "example.com#"},
		{HostName: "user@example.com"},
		{HostName: "example.com:80"},
		{HostName: "example.com\r\nHost: x"},
		{HostName: "fe80::1%x/path?"},
		{HostName: "example.com", IPv4: "fe80::1%x/path?"},
		{HostName: "example.com", IPv4: "10.0.0.1:8080"},
		{HostName: "example.com", IPv4: "10.0.0.1/path?"},
		{HostName: "example.com", IPv6: "[fd00::1]:80/path?"},
	} {
		nodes = append(nodes, n)
	}
	r := &tailcfg.MapResponse{
		PingRequest: &tailcfg.PingRequest{URL: "http://127.0.0.1/"},
		DERPMap: &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {Nodes: nodes},
			2: nil,
			3: {Nodes: []*tailcfg.DERPNode{{HostName: "example.com", InsecureForTests: true}}},
		}},
		Domain: "kept",
	}
	filterMapResponse(r)
	want := &tailcfg.MapResponse{
		DERPMap: &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {Nodes: good},
			2: nil,
			3: {Nodes: []*tailcfg.DERPNode{{HostName: "example.com"}}},
		}},
		Domain: "kept",
	}
	if !reflect.DeepEqual(r, want) {
		got, _ := json.Marshal(r)
		want, _ := json.Marshal(want)
		t.Errorf("got %s\nwant %s", got, want)
	}
	filterMapResponse(&tailcfg.MapResponse{KeepAlive: true})
}

// localService is an HTTP server on a private host's loopback interface that
// remembers the paths that it was asked for.
type localService struct {
	*httptest.Server
	mu    sync.Mutex
	paths []string
}

func newLocalService(t *testing.T, start func(*httptest.Server)) *localService {
	s := new(localService)
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.paths = append(s.paths, r.Method+" "+r.URL.Path)
	}))
	s.Config.ErrorLog = logger.StdLogger(logger.Discard)
	start(s.Server)
	t.Cleanup(s.Close)
	return s
}

func (s *localService) requests() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.paths, "\n")
}

// TestSlotRefusesRequests checks that the control server of an extra slot can't
// make this host send requests to services on it. It does the same to a main
// tailnet's tailscaled, to know that the test's requests would work.
func TestSlotRefusesRequests(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	addWAN(t)
	slot0 := startDaemon(t, onThisHost, "slot0", "--tun=userspace-networking --port=0", "/run/tailscale/tailscaled.sock")
	slot1 := startDaemon(t, onThisHost, "slot1", "--slot=1 --tun=userspace-networking --port=0", "/run/tailscale-1/tailscaled.sock")
	// check waits until s has got a request for each of the paths from slot 0,
	// and checks that it got none from slot 1.
	check := func(t *testing.T, s *localService, paths ...string) {
		t.Helper()
		if err := tstest.WaitFor(20*time.Second, func() error {
			for _, p := range paths {
				if !strings.Contains(s.requests(), "/slot0/"+p) {
					return errors.New("no request from slot 0 for " + p)
				}
			}
			return nil
		}); err != nil {
			t.Error(err)
		}
		if got := s.requests(); strings.Contains(got, "/slot1/") {
			t.Errorf("slot 1 sent a request; all requests are\n%s", got)
		}
	}

	t.Run("redirect", func(t *testing.T) {
		service := newLocalService(t, (*httptest.Server).Start)
		ln, err := net.Listen("tcp", net.JoinHostPort(wanAddr, "0"))
		if err != nil {
			t.Fatal(err)
		}
		control := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, service.URL+strings.TrimSuffix(r.URL.Path, "/key")+"/redirect", http.StatusFound)
		})}
		go control.Serve(ln)
		defer control.Close()
		for _, d := range []*testDaemon{slot1, slot0} {
			d.startLogin(t, &testTailnet{control: &testcontrol.Server{ExplicitBaseURL: "http://" + ln.Addr().String() + "/" + d.name}}, nil)
			if d == slot1 {
				if err := tstest.WaitFor(20*time.Second, func() error {
					if !strings.Contains(d.log(t), "the control server says that it is at "+service.URL) {
						return errors.New("slot 1 hasn't refused the redirect yet")
					}
					return nil
				}); err != nil {
					t.Error(err)
				}
			}
		}
		check(t, service, "redirect")
	})

	tn := newTestTailnet(t, "work", runDERP(t))
	slot1.login(t, tn, nil)
	slot0.login(t, tn, nil)

	t.Run("ping", func(t *testing.T) {
		service := newLocalService(t, (*httptest.Server).Start)
		types := []string{"", "TSMP", "disco", "ICMP", "peerapi"}
		for _, d := range []*testDaemon{slot1, slot0} {
			st, err := d.StatusWithoutPeers(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			for _, typ := range types {
				if !tn.control.AddPingRequest(st.Self.PublicKey, &tailcfg.PingRequest{
					URL:   service.URL + "/" + d.name + "/ping" + typ,
					Types: typ,
					IP:    st.TailscaleIPs[0],
				}) {
					t.Fatalf("%s isn't connected", d.name)
				}
				// The server keeps only the last message that it
				// hasn't sent yet.
				if err := tstest.WaitFor(5*time.Second, func() error {
					if !tn.control.AddRawMapResponse(st.Self.PublicKey, &tailcfg.MapResponse{KeepAlive: true}) {
						return errors.New("not sent yet")
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
		}
		check(t, service, "ping", "pingTSMP", "pingdisco", "pingICMP", "pingpeerapi")
	})

	t.Run("derp", func(t *testing.T) {
		service := newLocalService(t, (*httptest.Server).StartTLS)
		_, port, _ := net.SplitHostPort(service.Listener.Addr().String())
		for _, d := range []*testDaemon{slot1, slot0} {
			st, err := d.StatusWithoutPeers(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !tn.control.AddRawMapResponse(st.Self.PublicKey, &tailcfg.MapResponse{DERPMap: &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {
				RegionID:   1,
				RegionCode: "bad",
				Nodes: []*tailcfg.DERPNode{{
					Name:             "1a",
					RegionID:         1,
					HostName:         "example.com/" + d.name + "/derp?",
					IPv4:             "127.0.0.1",
					IPv6:             "none",
					DERPPort:         must.Get(strconv.Atoi(port)),
					InsecureForTests: true,
				}},
			}}}}) {
				t.Fatalf("%s isn't connected", d.name)
			}
			if err := tstest.WaitFor(20*time.Second, func() error {
				dm, err := d.CurrentDERPMap(t.Context())
				if err == nil && (dm.Regions[1] == nil || dm.Regions[1].RegionCode != "bad") {
					err = errors.New("the daemon doesn't have the DERP map yet")
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		check(t, service, "derp")
	})
}
