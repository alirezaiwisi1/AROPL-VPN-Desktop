package proxy

import (
	"context"
	"errors"
	"net"
	"net/url"
	"testing"
	"time"
)

func TestFastestLocationRejectsCachedAndIncompleteResults(t *testing.T) {
	results := []LocationPing{
		{Code: "US", PingMS: 20, Cached: true},
		{Code: "DE", PingMS: 80},
	}
	if best, ok := FastestLocation(results); !ok || best.Code != "DE" {
		t.Fatalf("fastest = %+v, %v; want freshly measured DE", best, ok)
	}
	results = append(results, LocationPing{Code: "JP", Error: "not measured in time", notMeasured: true})
	if _, ok := FastestLocation(results); ok {
		t.Fatal("selected a location from an incomplete measurement set")
	}
}

func TestPingLocationsWithNoTargets(t *testing.T) {
	called := false
	results := PingLocations(context.Background(), nil, PingRun{Meter: func(context.Context, Candidate) (time.Duration, error) {
		called = true
		return 0, nil
	}})
	if len(results) != 0 || called {
		t.Fatalf("empty measurement returned %v and called meter=%v", results, called)
	}
}

func TestPingSortingIsDeterministicForTies(t *testing.T) {
	results := []LocationPing{
		{Code: "US", Name: "Zulu", PingMS: 50},
		{Code: "GB", Name: "Alpha", PingMS: 50},
		{Code: "DE", Name: "Alpha", PingMS: 50},
	}
	sortPings(results)
	if got := results[0].Code + "," + results[1].Code + "," + results[2].Code; got != "GB,DE,US" {
		t.Fatalf("tie order = %s; want stable name order GB,DE,US", got)
	}
}

func TestTunnelMeterRetriesTransientConnectFailure(t *testing.T) {
	session := newCancelPingSession()
	session.open = func(attempt int) (net.Conn, error) {
		if attempt == 1 {
			return nil, errors.New("temporary CONNECT failure")
		}
		conn, peer := net.Pipe()
		_ = peer.Close()
		return conn, nil
	}
	replacePingSessionDialer(t, func(context.Context, *url.URL, string, time.Duration) (proxySession, error) {
		return session, nil
	})

	if _, err := TunnelMeter("token")(context.Background(), Candidate{Addr: "retry.example:443"}); err != nil {
		t.Fatalf("meter after transient failure: %v", err)
	}
	if got := session.opens.Load(); got != 2 {
		t.Fatalf("CONNECT attempts = %d, want 2", got)
	}
	if got := session.closeCount.Load(); got != 1 {
		t.Fatalf("session closes = %d, want 1", got)
	}
}
