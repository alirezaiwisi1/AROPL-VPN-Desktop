package service

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/serverlist"
)

func TestLockPingReturnsWhenWaitingRequestIsCancelled(t *testing.T) {
	mu := new(sync.Mutex)
	mu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	done := make(chan bool, 1)
	go func() {
		close(started)
		done <- lockPing(ctx, mu)
	}()
	<-started
	cancel()
	select {
	case locked := <-done:
		if locked {
			mu.Unlock()
			t.Fatal("canceled waiter acquired the ping lock")
		}
	case <-time.After(time.Second):
		mu.Unlock()
		t.Fatal("ping lock wait did not observe cancellation")
	}
	mu.Unlock()
}

func TestCancelledMeasurementDoesNotUpdatePingCaches(t *testing.T) {
	oldNetwork, oldPing := networkNow, pingLocations
	t.Cleanup(func() { networkNow, pingLocations = oldNetwork, oldPing })
	networkNow = func() (string, bool) { return "home", true }
	started := make(chan struct{})
	pingLocations = func(ctx context.Context, _ []proxy.Candidate, _ string, _ func(proxy.LocationPing)) []proxy.LocationPing {
		close(started)
		<-ctx.Done()
		return []proxy.LocationPing{{Code: "NL", PingMS: 50}, {Code: "US", Error: "timeout"}}
	}

	oldAt := time.Now().Add(-time.Minute)
	oldSkip := time.Now().Add(5 * time.Minute)
	d := &Daemon{
		countries: []serverlist.Country{pingCountry("NL"), pingCountry("US")},
		pings:     []proxy.LocationPing{{Code: "NL", PingMS: 75}},
		pingedAt:  oldAt,
		pingSkip:  map[string]time.Time{"US": oldSkip},
	}
	d.pingSkipNetwork = d.pingNetworkKey()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.measureLocations(ctx, "token", nil, true, PingProgress{})
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		cancel()
		t.Fatal("measurement did not reach the ping operation")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("measurement did not finish after cancellation")
	}
	if len(d.pings) != 1 || d.pings[0].Code != "NL" || d.pings[0].PingMS != 75 || !d.pingedAt.Equal(oldAt) {
		t.Fatalf("canceled measurement changed cached pings: pings=%+v at=%v", d.pings, d.pingedAt)
	}
	if got := d.pingSkip["US"]; !got.Equal(oldSkip) {
		t.Fatalf("canceled measurement changed skip cache: US until %v, want %v", got, oldSkip)
	}
}
