package service

import (
	"context"
	"crypto/sha256"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/serverlist"
)

func fakePingNetwork(t *testing.T) *string {
	t.Helper()
	network := "home"
	oldNetwork, oldPing := networkNow, pingLocations
	oldWarp := warpActive.Load()
	t.Cleanup(func() {
		networkNow, pingLocations = oldNetwork, oldPing
		warpActive.Store(oldWarp)
	})
	networkNow = func() (string, bool) { return network, true }
	warpActive.Store(false)
	return &network
}

func selectionPings(countries []serverlist.Country, latency map[string]int64) []proxy.LocationPing {
	var results []proxy.LocationPing
	for _, target := range proxy.PingTargets(countries) {
		results = append(results, proxy.LocationPing{
			Code: target.CountryCode, Name: target.CountryName, Server: target.Addr,
			PingMS: latency[target.CountryCode],
		})
	}
	return proxy.MergePings(nil, results)
}

func seedFastestCache(d *Daemon, at time.Time, latency map[string]int64, pass ...string) {
	activePass := "token"
	if len(pass) > 0 {
		activePass = pass[0]
	}
	d.fastestPings = selectionPings(d.countries, latency)
	d.fastestPingsAt = at
	d.fastestNetwork = d.pingNetworkKey()
	d.fastestPassKey = sha256.Sum256([]byte(activePass))
}

func TestResolveFastestCountryReusesRecentCompleteCache(t *testing.T) {
	fakePingNetwork(t)
	countries := []serverlist.Country{pingCountry("NL"), pingCountry("DE")}
	d := &Daemon{countries: countries}
	seedFastestCache(d, time.Now(), map[string]int64{"NL": 80, "DE": 40})
	pingLocations = func(context.Context, []proxy.Candidate, string, func(proxy.LocationPing)) []proxy.LocationPing {
		t.Fatal("a valid full cache was probed again")
		return nil
	}
	if got := d.resolveFastestCountry(context.Background(), "token"); got != "DE" {
		t.Fatalf("selected %q; want DE from the recent cache", got)
	}
}

func TestResolveFastestCountryRefreshesExpiredCache(t *testing.T) {
	fakePingNetwork(t)
	countries := []serverlist.Country{pingCountry("NL"), pingCountry("DE")}
	d := &Daemon{countries: countries}
	seedFastestCache(d, time.Now().Add(-pingReuseAge-time.Second), map[string]int64{"NL": 20, "DE": 100})
	var calls atomic.Int32
	pingLocations = func(_ context.Context, targets []proxy.Candidate, _ string, _ func(proxy.LocationPing)) []proxy.LocationPing {
		calls.Add(1)
		return selectionPingsFromTargets(targets, map[string]int64{"NL": 90, "DE": 40})
	}
	if got := d.resolveFastestCountry(context.Background(), "token"); got != "DE" {
		t.Fatalf("selected %q; want DE after refresh", got)
	}
	if calls.Load() != 1 || time.Since(d.fastestPingsAt) > time.Second {
		t.Fatalf("probe calls=%d refreshed_at=%v", calls.Load(), d.fastestPingsAt)
	}
}

func TestResolveFastestCountryInvalidatesCacheOnNetworkChange(t *testing.T) {
	network := fakePingNetwork(t)
	d := &Daemon{countries: []serverlist.Country{pingCountry("NL"), pingCountry("DE")}}
	seedFastestCache(d, time.Now(), map[string]int64{"NL": 20, "DE": 100})
	*network = "office"
	d.networkChanges.Add(1)
	var calls atomic.Int32
	pingLocations = func(_ context.Context, targets []proxy.Candidate, _ string, _ func(proxy.LocationPing)) []proxy.LocationPing {
		calls.Add(1)
		return selectionPingsFromTargets(targets, map[string]int64{"NL": 90, "DE": 40})
	}
	if got := d.resolveFastestCountry(context.Background(), "token"); got != "DE" {
		t.Fatalf("selected %q; want DE after network change", got)
	}
	if calls.Load() != 1 {
		t.Fatalf("probe calls=%d; want one after network change", calls.Load())
	}
}

func TestResolveFastestCountryInvalidatesAfterReportedNetworkChange(t *testing.T) {
	fakePingNetwork(t)
	networkNow = func() (string, bool) { return "", false }
	d := &Daemon{countries: []serverlist.Country{pingCountry("NL"), pingCountry("DE")}}
	seedFastestCache(d, time.Now(), map[string]int64{"NL": 20, "DE": 100})
	d.networkChanges.Add(1)
	var calls atomic.Int32
	pingLocations = func(_ context.Context, targets []proxy.Candidate, _ string, _ func(proxy.LocationPing)) []proxy.LocationPing {
		calls.Add(1)
		return selectionPingsFromTargets(targets, map[string]int64{"NL": 90, "DE": 40})
	}
	if got := d.resolveFastestCountry(context.Background(), "token"); got != "DE" {
		t.Fatalf("selected %q; want DE after reported network change", got)
	}
	if calls.Load() != 1 {
		t.Fatalf("probe calls=%d; want one after reported network change", calls.Load())
	}
}

func TestResolveFastestCountryInvalidatesWhenServerTargetsChange(t *testing.T) {
	fakePingNetwork(t)
	d := &Daemon{countries: []serverlist.Country{pingCountry("NL"), pingCountry("DE")}}
	seedFastestCache(d, time.Now(), map[string]int64{"NL": 20, "DE": 100})
	d.countries[0].Cities[0].Servers[0].Hostname = "new-nl.example"
	var calls atomic.Int32
	pingLocations = func(_ context.Context, targets []proxy.Candidate, _ string, _ func(proxy.LocationPing)) []proxy.LocationPing {
		calls.Add(1)
		return selectionPingsFromTargets(targets, map[string]int64{"NL": 90, "DE": 40})
	}
	if got := d.resolveFastestCountry(context.Background(), "token"); got != "DE" {
		t.Fatalf("selected %q; want DE after server-list change", got)
	}
	if calls.Load() != 1 {
		t.Fatalf("probe calls=%d; want one after server-list change", calls.Load())
	}
}

func TestResolveFastestCountryInvalidatesWhenActivePassChanges(t *testing.T) {
	fakePingNetwork(t)
	d := &Daemon{countries: []serverlist.Country{pingCountry("NL"), pingCountry("DE")}}
	seedFastestCache(d, time.Now(), map[string]int64{"NL": 20, "DE": 100}, "old-pass")
	var calls atomic.Int32
	pingLocations = func(_ context.Context, targets []proxy.Candidate, token string, _ func(proxy.LocationPing)) []proxy.LocationPing {
		calls.Add(1)
		if token != "new-pass" {
			t.Fatalf("measurement token = %q; want new-pass", token)
		}
		return selectionPingsFromTargets(targets, map[string]int64{"NL": 90, "DE": 40})
	}
	if got := d.resolveFastestCountry(context.Background(), "new-pass"); got != "DE" {
		t.Fatalf("selected %q; want DE from the new pass measurement", got)
	}
	if calls.Load() != 1 || d.fastestPassKey != sha256.Sum256([]byte("new-pass")) {
		t.Fatalf("refresh calls=%d, cache key updated=%t", calls.Load(), d.fastestPassKey == sha256.Sum256([]byte("new-pass")))
	}
}

func TestPartialPingDoesNotRenewFastestSelectionCache(t *testing.T) {
	fakePingNetwork(t)
	d := &Daemon{countries: []serverlist.Country{pingCountry("NL"), pingCountry("DE")}}
	oldAt := time.Now().Add(-time.Minute)
	seedFastestCache(d, oldAt, map[string]int64{"NL": 80, "DE": 40})
	oldSnapshot := append([]proxy.LocationPing(nil), d.fastestPings...)
	pingLocations = func(_ context.Context, targets []proxy.Candidate, _ string, _ func(proxy.LocationPing)) []proxy.LocationPing {
		return selectionPingsFromTargets(targets, map[string]int64{"NL": 70})
	}
	if _, _ = d.measureLocations(context.Background(), "token", []string{"NL"}, true, PingProgress{}); d.pingedAt.IsZero() {
		t.Fatal("the partial request did not update the dashboard's latest-ping timestamp")
	}
	if !d.fastestPingsAt.Equal(oldAt) || len(d.fastestPings) != len(oldSnapshot) {
		t.Fatalf("partial request renewed or replaced the full selection cache: at=%v pings=%+v", d.fastestPingsAt, d.fastestPings)
	}
	for i := range oldSnapshot {
		if d.fastestPings[i] != oldSnapshot[i] {
			t.Fatalf("partial request changed cached selection row %d: got %+v want %+v", i, d.fastestPings[i], oldSnapshot[i])
		}
	}
}

func TestConcurrentFastestResolutionSharesExpiredRefresh(t *testing.T) {
	fakePingNetwork(t)
	d := &Daemon{countries: []serverlist.Country{pingCountry("NL"), pingCountry("DE")}}
	seedFastestCache(d, time.Now().Add(-pingReuseAge-time.Second), map[string]int64{"NL": 80, "DE": 90})
	var calls atomic.Int32
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	pingLocations = func(_ context.Context, targets []proxy.Candidate, _ string, _ func(proxy.LocationPing)) []proxy.LocationPing {
		calls.Add(1)
		entered <- struct{}{}
		<-release
		return selectionPingsFromTargets(targets, map[string]int64{"NL": 70, "DE": 40})
	}

	d.pingMu.Lock()
	ready, start := make(chan struct{}, 2), make(chan struct{})
	done := make(chan string, 2)
	for range 2 {
		go func() {
			ready <- struct{}{}
			<-start
			done <- d.resolveFastestCountry(context.Background(), "token")
		}()
	}
	<-ready
	<-ready
	close(start)
	time.Sleep(50 * time.Millisecond)
	d.pingMu.Unlock()
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("no refresh started")
	}
	close(release)
	for range 2 {
		select {
		case got := <-done:
			if got != "DE" {
				t.Fatalf("selected %q; want DE", got)
			}
		case <-time.After(time.Second):
			t.Fatal("concurrent resolution did not finish")
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("refresh calls=%d; want one", calls.Load())
	}
}

func TestEmptyFilteredPingDoesNotAdvanceTimestamp(t *testing.T) {
	fakePingNetwork(t)
	at := time.Now().Add(-time.Minute)
	d := &Daemon{
		countries: []serverlist.Country{pingCountry("NL")},
		pings:     []proxy.LocationPing{{Code: "NL", PingMS: 80}},
		pingedAt:  at,
	}
	pingLocations = func(context.Context, []proxy.Candidate, string, func(proxy.LocationPing)) []proxy.LocationPing {
		t.Fatal("an unmatched code should not start a probe")
		return nil
	}
	results, gotAt := d.measureLocations(context.Background(), "token", []string{"ZZ"}, false, PingProgress{})
	if len(results) != 0 || !gotAt.Equal(at) || !d.pingedAt.Equal(at) {
		t.Fatalf("empty result=%v returned_at=%v cached_at=%v; want prior timestamp %v", results, gotAt, d.pingedAt, at)
	}
}

func selectionPingsFromTargets(targets []proxy.Candidate, latency map[string]int64) []proxy.LocationPing {
	var results []proxy.LocationPing
	for _, target := range targets {
		results = append(results, proxy.LocationPing{
			Code: target.CountryCode, Name: target.CountryName, Server: target.Addr,
			PingMS: latency[target.CountryCode],
		})
	}
	return proxy.MergePings(nil, results)
}
