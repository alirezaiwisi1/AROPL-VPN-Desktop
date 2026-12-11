package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// fakeWarp makes this test binary stand in for the WARP engine: "ready"
// has a tunnel and keeps it; "drop" loses it a moment later; "plain" and
// "via" have one only directly or only through Mozilla.
const fakeWarp = "ARMAN_VPN_TEST_FAKE_WARP"

func TestMain(m *testing.M) {
	if mode := os.Getenv(fakeWarp); mode != "" {
		bind, via := "", false
		for i, a := range os.Args[:len(os.Args)-1] {
			switch a {
			case "--bind":
				bind = os.Args[i+1]
			case "--upstream":
				via = true
			}
		}
		// "plain": a tunnel only directly; "via": only through Mozilla.
		if mode == "plain" && via || mode == "via" && !via {
			time.Sleep(time.Minute)
			os.Exit(0)
		}
		fmt.Println("[2026-12-02T12:00:00Z INFO  aether::socks] [+] socks5 server listening on " + bind)
		if mode == "drop" {
			time.Sleep(400 * time.Millisecond)
			fmt.Println("[2026-12-02T12:00:01Z WARN  aether::masque] [-] MASQUE tunnel ended: test; reconnecting")
		}
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// startFakeWarp runs the fake engine as WARP, carrying the connections,
// with a short grace.
func startFakeWarp(t *testing.T, mode string, grace time.Duration) *Daemon {
	t.Helper()
	d := newTestDaemon(t)
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeWarp, mode)
	warp.SetBinary(bin)
	oldGrace, oldCheck := warpIdleGrace, warpIdleCheck
	warpIdleGrace, warpIdleCheck = grace, 50*time.Millisecond
	t.Cleanup(func() {
		warp.Default.Stop()
		warp.SetBinary("")
		warpActive.Store(false)
		warpIdleGrace, warpIdleCheck = oldGrace, oldCheck
	})
	if _, err := warp.Default.StartWith(t.TempDir(), ""); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := warp.Default.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	warpActive.Store(true)
	return d
}

// waitWarp reports whether the engine runs after up to wait, as running
// expects: it returns as soon as it does.
func waitWarp(running bool, wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for {
		if (warp.Default.Address() != "") == running {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Turned off, WARP's tunnel is kept for the grace: on again within it, it
// stays; off for longer, it stops.
func TestWarpKeptWhileBrieflyOff(t *testing.T) {
	d := startFakeWarp(t, "ready", 600*time.Millisecond)
	d.setOn(false)
	time.Sleep(200 * time.Millisecond)
	d.setOn(true)
	if waitWarp(false, time.Second) {
		t.Fatal("WARP stopped although the proxy was on again within the grace")
	}
	d.setOn(false)
	if !waitWarp(false, 3*time.Second) {
		t.Fatal("WARP still runs after the grace")
	}
	if warpActive.Load() {
		t.Fatal("still marked as carrying the connections")
	}
}

// A tunnel that ends while the proxy is off is not searched for again:
// the engine stops at once, whatever is left of the grace.
func TestWarpStopsWhenTunnelEndsWhileOff(t *testing.T) {
	d := startFakeWarp(t, "drop", time.Minute)
	d.setOn(false)
	if !waitWarp(false, 3*time.Second) {
		t.Fatal("WARP still runs after its tunnel ended while off")
	}
}

// A connect given up stops a WARP engine with no tunnel, as turning the
// proxy off does: it does not search on while the VPN shows off.
func TestWarpStopsWhenAConnectIsGivenUp(t *testing.T) {
	d := startFakeWarp(t, "drop", time.Minute)
	d.Connect()
	d.mu.Lock()
	attempt := d.connectAttempt
	d.mu.Unlock()
	d.failConnect(attempt, proxy.FailureOther)
	d.setOn(false) // the app's own off after the failure changes nothing
	if !waitWarp(false, 3*time.Second) {
		t.Fatal("WARP still runs after the connect was given up")
	}
}

// A network change while the proxy is off stops the WARP kept for it.
func TestWarpStopsOnNetworkChangeWhileOff(t *testing.T) {
	d := startFakeWarp(t, "ready", time.Minute)
	d.setOn(false)
	d.networkChange(true)
	if !waitWarp(false, time.Second) {
		t.Fatal("WARP still runs after the network changed while off")
	}
}

// A connection while WARP carries the connections but has had no tunnel
// past the grace does not wait on that engine: it is stopped, and the
// connection decides anew.
func TestWarpWithoutTunnelStartsAgain(t *testing.T) {
	d := startFakeWarp(t, "drop", time.Minute)
	old := warpResetGrace
	warpResetGrace = 0
	t.Cleanup(func() { warpResetGrace = old })
	deadline := time.Now().Add(3 * time.Second)
	for warp.Default.Ready() {
		if time.Now().After(deadline) {
			t.Fatal("the fake tunnel did not end")
		}
		time.Sleep(20 * time.Millisecond)
	}
	d.cfg.Network.WarpEnabled = true
	var throughWarp bool
	_, err := d.connectWithWarp(context.Background(), func(context.Context) (*proxy.Controller, error) {
		throughWarp = warpActive.Load()
		return nil, nil
	})
	if err != nil || throughWarp {
		t.Fatalf("connected through the engine without a tunnel: err=%v", err)
	}
	if warp.Default.Address() != "" {
		t.Fatal("the engine without a tunnel still runs")
	}
}

// Back from "always through WARP" to Automatic, the next connection tries
// directly first again: the WARP the other mode used is not kept on.
func TestWarpAlwaysToAutomaticTriesDirectly(t *testing.T) {
	startFakeWarp(t, "ready", time.Minute)
	n := config.Network{WarpEnabled: true, WarpAlways: true}
	if err := configureAPIRelay(n); err != nil {
		t.Fatal(err)
	}
	warpActive.Store(true) // the "always" connection went through WARP
	if err := configureAPIRelay(n); err != nil || !warpActive.Load() {
		t.Fatalf("the same mode applied again dropped WARP: err=%v", err)
	}
	n.WarpAlways = false
	if err := configureAPIRelay(n); err != nil {
		t.Fatal(err)
	}
	if warpActive.Load() {
		t.Fatal("back on Automatic, the connections still go through WARP")
	}
	if warp.Default.Address() == "" {
		t.Fatal("the engine was stopped; it stays for a direct connection that fails")
	}
	t.Cleanup(func() { _ = configureAPIRelay(config.Network{}) })
}

// A stop forgets that WARP carried the connections: the phone's process
// hosts the next start, which found it set with no engine, never started
// one, and sent every connection to its closed port.
func TestWarpForgottenAfterShutdown(t *testing.T) {
	d := newTestDaemon(t)
	d.mu.Lock()
	d.cfg.Dashboard.Listen = "127.0.0.1:0"
	d.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- d.Run() }()
	warpActive.Store(true)
	t.Cleanup(func() { warpActive.Store(false) })
	d.Shutdown()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return")
	}
	if warpActive.Load() {
		t.Fatal("WARP is still taken for carrying the connections")
	}
}

// A WARP prewarm still starting when the direct connection succeeds is
// stopped once it has started: it does not outlive the direct connection.
func TestWarpPrewarmFinishingAfterADirectConnectionStops(t *testing.T) {
	d := startFakeWarp(t, "ready", time.Minute)
	warp.Default.Stop()
	warpActive.Store(false)
	d.cfg.Network.WarpEnabled = true
	dir := t.TempDir()
	release, finished := make(chan struct{}), make(chan struct{})
	oldHead, oldPrewarm := warpHeadStart, prewarmWarp
	warpHeadStart = 10 * time.Millisecond
	prewarmWarp = func(*Daemon, context.Context) error {
		defer close(finished)
		<-release // the direct connection succeeds meanwhile
		_, err := warp.Default.StartWith(dir, "")
		return err
	}
	t.Cleanup(func() { warpHeadStart, prewarmWarp = oldHead, oldPrewarm })
	_, err := d.connectWithWarp(context.Background(), func(context.Context) (*proxy.Controller, error) {
		time.Sleep(100 * time.Millisecond) // past the head start
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	<-finished
	if !waitWarp(false, 3*time.Second) {
		t.Fatal("the WARP engine still runs after the direct connection succeeded")
	}
	if d.warpNeededRecently(d.operator(context.Background()).key) {
		t.Fatal("the network was noted as needing WARP")
	}
}

// warpOff readies the fake engine for connectWithWarp: off, not carrying
// the connections (newTestDaemon gives it a folder of its own).
func warpOff(t *testing.T) *Daemon {
	t.Helper()
	d := startFakeWarp(t, "ready", time.Minute)
	warp.Default.Stop()
	warpActive.Store(false)
	t.Cleanup(func() { warp.SetGool(false) })
	d.cfg.Network.WarpEnabled = true
	return d
}

// A direct connection that fails is made again through WARP, and the
// network is remembered as needing it; one try direct, one through WARP.
func TestWarpAfterDirectFails(t *testing.T) {
	d := warpOff(t)
	var calls int
	var directFirst, throughWarp bool
	_, err := d.connectWithWarp(context.Background(), func(ctx context.Context) (*proxy.Controller, error) {
		calls++
		if calls == 1 {
			directFirst = !warpActive.Load()
			return nil, errors.New("blocked")
		}
		throughWarp = warpActive.Load()
		return nil, nil
	})
	if err != nil || calls != 2 || !directFirst || !throughWarp {
		t.Fatalf("err=%v calls=%d directFirst=%t throughWarp=%t", err, calls, directFirst, throughWarp)
	}
	if !d.warpNeededRecently(d.operator(context.Background()).key) {
		t.Fatal("the network was not remembered as needing WARP")
	}
}

// The remembered "needs WARP" survives a gool toggle (which restarts the
// engine): the next connect goes through WARP with no direct try. Another
// network does not inherit it (the modem's to the SIM, where WARP may be
// blocked), nor does one that cannot be told.
func TestWarpNeededSurvivesGoolToggle(t *testing.T) {
	d := warpOff(t)
	here := d.operator(context.Background()).key
	d.noteWarpNeeded(here)
	warp.SetGool(false)
	n := d.cfg.Network
	n.WarpGool = true
	if err := configureAPIRelay(n); err != nil {
		t.Fatal(err)
	}
	d.cfg.Network = n
	var calls int
	_, err := d.connectWithWarp(context.Background(), func(ctx context.Context) (*proxy.Controller, error) {
		calls++
		if !warpActive.Load() {
			t.Error("tried directly after the gool toggle")
		}
		return nil, nil
	})
	if err != nil || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
	if d.warpNeededRecently("") {
		t.Fatal("an unknown network inherited WARP")
	}
	d.networkChange(true)
	if d.warpNeededRecently(d.operator(context.Background()).key) || warpActive.Load() {
		t.Fatal("WARP kept after a network change")
	}
}

// The user's case: Mozilla needed WARP on the modem; on the SIM (another
// network) the next connect tries Mozilla directly first, not WARP.
func TestWarpNeededNotInheritedByNextNetwork(t *testing.T) {
	d := warpOff(t)
	d.noteWarpNeeded(d.operator(context.Background()).key)
	d.networkChange(true)
	var directFirst bool
	calls := 0
	_, err := d.connectWithWarp(context.Background(), func(ctx context.Context) (*proxy.Controller, error) {
		calls++
		directFirst = !warpActive.Load()
		return nil, nil
	})
	if err != nil || calls != 1 || !directFirst {
		t.Fatalf("err=%v calls=%d directFirst=%t", err, calls, directFirst)
	}
}

// On a network that needed WARP, a connect that fails through it is tried
// directly, so a wrong memory never holds the connect on WARP for good.
func TestWarpNeededFailsOverToDirect(t *testing.T) {
	d := warpOff(t)
	d.noteWarpNeeded(d.operator(context.Background()).key)
	var direct int
	_, err := d.connectWithWarp(context.Background(), func(ctx context.Context) (*proxy.Controller, error) {
		if warpActive.Load() {
			return nil, errors.New("blocked through WARP")
		}
		direct++
		return nil, nil
	})
	if err != nil || direct != 1 {
		t.Fatalf("err=%v direct=%d", err, direct)
	}
}

// "Always through WARP" with WARP up but Mozilla not answering falls back
// to WARP alone, keeps WARP carrying it, and tries Mozilla again once
// warpFallbackRetry has passed.
func TestWarpAlwaysFallsBackToWarpOnly(t *testing.T) {
	startFakeWarp(t, "ready", time.Minute)
	t.Cleanup(func() { warpOnlyFallback.Store(false) })
	n := config.Network{WarpEnabled: true, WarpAlways: true}
	if err := configureAPIRelay(n); err != nil {
		t.Fatal(err)
	}
	if fallBackToWarpOnly(n) {
		t.Fatal("fell back while WARP did not carry the connections")
	}
	warpActive.Store(true) // the "always" connection went through WARP
	if !fallBackToWarpOnly(n) || !warpOnly(n) {
		t.Fatal("did not fall back to WARP alone")
	}
	warpActive.Store(true) // as connectWarpOnly does
	if err := configureAPIRelay(n); err != nil || !warpActive.Load() {
		t.Fatalf("WARP alone dropped WARP: err=%v", err)
	}
	if !warpOnly(config.Network{WarpEnabled: true}) || warpOnly(config.Network{}) {
		t.Fatal("the fallback did not apply on Automatic, or applied with WARP off")
	}
	expireWarpFallback(n)
	if !warpOnly(n) {
		t.Fatal("WARP alone ended before warpFallbackRetry")
	}
	warpOnlyFallbackAt.Store(time.Now().Add(-warpFallbackRetry - time.Second).UnixNano())
	expireWarpFallback(n)
	if warpOnly(n) || warpActive.Load() {
		t.Fatal("still on WARP alone after warpFallbackRetry")
	}
}

// "Always through WARP" on network.warp_path direct never connects
// directly: when WARP does not come up, the connection fails with a
// WarpError.
func TestWarpAlwaysNeverDirect(t *testing.T) {
	d := startFakeWarp(t, "ready", time.Minute)
	warp.Default.Stop()
	warpActive.Store(false)
	d.cfg.Network.WarpEnabled, d.cfg.Network.WarpAlways, d.cfg.Network.WarpPath = true, true, config.WarpPathDirect
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // WARP cannot get a tunnel
	_, err := d.connectWithWarp(ctx, func(context.Context) (*proxy.Controller, error) {
		t.Fatal("connected directly")
		return nil, nil
	})
	var warpErr *proxy.WarpError
	if !errors.As(err, &warpErr) {
		t.Fatalf("err=%v, want a WarpError", err)
	}
}

// "Always through WARP" (path direct) with WARP up: one try, through WARP, bounded by
// warpAlwaysMozillaWait so WARP alone takes over when Mozilla is slow.
func TestWarpAlwaysTriesOnlyThroughWarp(t *testing.T) {
	d := warpOff(t)
	d.cfg.Network.WarpAlways, d.cfg.Network.WarpPath = true, config.WarpPathDirect
	if err := configureAPIRelay(d.cfg.Network); err != nil { // as a save does
		t.Fatal(err)
	}
	old := warpAlwaysMozillaWait
	warpAlwaysMozillaWait = 50 * time.Millisecond
	t.Cleanup(func() { warpAlwaysMozillaWait = old })
	var calls int
	_, err := d.connectWithWarp(context.Background(), func(ctx context.Context) (*proxy.Controller, error) {
		calls++
		if !warpActive.Load() {
			t.Error("tried directly on warp_always")
		}
		<-ctx.Done() // Mozilla through WARP is slow
		return nil, ctx.Err()
	})
	if calls != 1 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}

// While WARP alone carries the connections, TCP to any port goes; what
// leads nowhere still does not.
func TestTunnelAllowsAnyPortThroughWarpAlone(t *testing.T) {
	d := startFakeWarp(t, "ready", time.Minute)
	d.cfg.Network.WarpOnly = true
	if !d.TunnelAllows("chat.example", "5222") {
		t.Fatal("port 5222 refused through WARP alone")
	}
	if d.TunnelAllows("198.18.0.7", "5222") {
		t.Fatal("a dead end allowed")
	}
	warpActive.Store(false)
	if d.TunnelAllows("chat.example", "5222") {
		t.Fatal("port 5222 allowed before WARP carries the connections")
	}
}

// An engine that just lost its tunnel (its own reconnect, or a search on a
// new network) is left to it: a connection does not start it again.
func TestWarpNotResetWithinGrace(t *testing.T) {
	d := startFakeWarp(t, "drop", time.Minute)
	d.cfg.Network.WarpEnabled, d.cfg.Network.WarpAlways = true, true
	time.Sleep(600 * time.Millisecond) // the tunnel is lost
	if warp.Default.Ready() {
		t.Fatal("the fake tunnel was not lost")
	}
	if _, err := d.connectWithWarp(context.Background(), func(context.Context) (*proxy.Controller, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	if warp.Default.Address() == "" || !warpActive.Load() {
		t.Fatal("the engine was reset within the grace")
	}
}

// After a reconnect found Mozilla blocked directly on this network, the
// connect that follows goes through WARP with no second direct try.
func TestBlockedDirectlyConnectsThroughWarpFirst(t *testing.T) {
	d := warpOff(t)
	d.directBlocked.Store(d.networkChanges.Load() + 1)
	var calls int
	var throughWarp bool
	_, err := d.connectWithWarp(context.Background(), func(ctx context.Context) (*proxy.Controller, error) {
		calls++
		throughWarp = warpActive.Load()
		return nil, nil
	})
	if err != nil || calls != 1 || !throughWarp {
		t.Fatalf("err=%v calls=%d throughWarp=%t", err, calls, throughWarp)
	}
}

// A save that turns gool on and sets the WARP server name applies both: the
// running engine stops, and its next start has the "custom" way first; the
// same settings again leave a running engine alone.
func TestWarpSNISavedWithGool(t *testing.T) {
	d := startFakeWarp(t, "ready", time.Minute)
	t.Cleanup(func() { warp.SetGool(false); evasion.SetCustomSNI("") })
	n := d.cfg.Network
	n.WarpGool, n.WarpSNI = true, "chatgpt.com"
	if err := configureAPIRelay(n); err != nil {
		t.Fatal(err)
	}
	if warp.Default.Address() != "" || warpActive.Load() {
		t.Fatal("the engine kept running on its old ways")
	}
	if ways := evasion.Tunnels(); ways[0].Name != "custom" || ways[0].Args[1] != "chatgpt.com" {
		t.Fatalf("ways %v", ways)
	}
	if _, err := warp.Default.StartWith(t.TempDir(), ""); err != nil {
		t.Fatal(err)
	}
	if err := configureAPIRelay(n); err != nil {
		t.Fatal(err)
	}
	if warp.Default.Address() == "" {
		t.Fatal("unchanged settings stopped the engine")
	}
}

// The status says "always through WARP" for the Telegram calls switch, but
// not for WARP alone or with WARP off.
func TestWarpStatusAlways(t *testing.T) {
	d := warpOff(t)
	n := d.cfg.Network
	for _, c := range []struct {
		always, only, enabled, want bool
	}{{true, false, true, true}, {true, true, true, false}, {true, false, false, false}, {false, false, true, false}} {
		n.WarpAlways, n.WarpOnly, n.WarpEnabled = c.always, c.only, c.enabled
		if got := warpStatus(n).Always; got != c.want {
			t.Errorf("%+v: always=%t", c, got)
		}
	}
}

// WARP alone waits for the ways its engine really tries: gool goes without
// the IPv6 one, so it waits one way less.
func TestWarpLadderWaitCountsTheEngineWays(t *testing.T) {
	t.Cleanup(func() { warp.SetGool(false) })
	warp.SetGool(false)
	plain := warpLadderWait()
	warp.SetGool(true)
	if got, want := warpLadderWait(), plain*5/6; got != want {
		t.Fatalf("gool waits %s, want %s (plain %s)", got, want, plain)
	}
}

// Through WARP Mozilla's data is tried directly first; when that fails the
// data goes through WARP too, and the next connect on this network goes
// so at once.
func TestConnectSplitFallsBackToChain(t *testing.T) {
	d := warpOff(t)
	t.Cleanup(func() { proxy.SetDirectData(false) })
	var paths []bool
	connect := func(context.Context) (*proxy.Controller, error) {
		paths = append(paths, proxy.DirectData())
		if proxy.DirectData() {
			return nil, errors.New("the pass is bound to WARP's exit")
		}
		return nil, nil
	}
	if _, err := d.connectSplit(context.Background(), connect); err != nil || len(paths) != 2 || !paths[0] || paths[1] {
		t.Fatalf("err=%v paths=%v", err, paths)
	}
	paths = nil
	if _, err := d.connectSplit(context.Background(), connect); err != nil || len(paths) != 1 || paths[0] {
		t.Fatalf("again: err=%v paths=%v", err, paths)
	}
}

// Automatic that went to WARP, with Mozilla not answering through it, goes
// on WARP alone too, instead of failing.
func TestAutomaticFallsBackToWarpOnly(t *testing.T) {
	startFakeWarp(t, "ready", time.Minute)
	t.Cleanup(func() { warpOnlyFallback.Store(false) })
	n := config.Network{WarpEnabled: true}
	warpActive.Store(false)
	if err := configureAPIRelay(n); err != nil {
		t.Fatal(err)
	}
	if fallBackToWarpOnly(n) {
		t.Fatal("fell back while Mozilla went directly")
	}
	warpActive.Store(true)
	if !fallBackToWarpOnly(n) || !warpOnly(n) {
		t.Fatal("Automatic did not fall back to WARP alone")
	}
}
