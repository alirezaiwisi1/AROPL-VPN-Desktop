package service

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
	"github.com/armanlife/arman-vpn-client/core/internal/guardian"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// sleepyEngine is an engine whose wake only installs a new (empty)
// controller, counting wakes.
func sleepyEngine(t *testing.T, idleSleep time.Duration) (*Daemon, *proxyEngine, *atomic.Int32) {
	t.Helper()
	d := newTestDaemon(t)
	cfg := d.config()
	cfg.Proxy.IdleSleep = config.Duration(idleSleep)
	if _, err := d.updateSettings(cfg, nil); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &proxyEngine{controller: &proxy.Controller{}, listener: ln}
	e.routed = proxy.NewRoutedOpener(&engineUpstream{d: d, engine: e})
	t.Cleanup(func() { _ = ln.Close(); e.routed.Close() })
	e.idle.touch()
	d.mu.Lock()
	d.engine = e
	d.mu.Unlock()
	var wakes atomic.Int32
	d.wakeHook = func(e *proxyEngine) error {
		time.Sleep(20 * time.Millisecond) // a pass and a session take a while
		wakes.Add(1)
		e.idle.mu.Lock()
		e.controller, e.idle.sleeping = &proxy.Controller{}, time.Time{}
		e.idle.mu.Unlock()
		return nil
	}
	return d, e, &wakes
}

func idleFor(e *proxyEngine, d time.Duration) {
	e.idle.mu.Lock()
	e.idle.lastUsed = time.Now().Add(-d)
	e.idle.mu.Unlock()
}

// The proxy sleeps only after the idle time without use, and wakes once
// for many connections arriving together.
func TestIdleSleepAndWake(t *testing.T) {
	d, e, wakes := sleepyEngine(t, 15*time.Minute)

	idleFor(e, 10*time.Minute)
	if d.sleepIfIdle(e) {
		t.Fatal("not idle long enough")
	}
	idleFor(e, 16*time.Minute)
	if !d.sleepIfIdle(e) || e.currentController() != nil || e.asleepSince().IsZero() {
		t.Fatal("idle for 16 minutes: asleep")
	}
	if view, _ := d.StatusView(); view.Pass != nil || view.Proxy == nil || view.Proxy.SleepingSince.IsZero() {
		t.Fatal("a sleeping proxy reports no pass and since when it sleeps")
	}

	// Connections arriving together wake it once.
	var wg sync.WaitGroup
	releases := make(chan func(), 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, release, err := d.useController(e, wakeForClient)
			if err != nil || c == nil {
				t.Error(err)
				return
			}
			releases <- release
		}()
	}
	wg.Wait()
	close(releases)
	if wakes.Load() != 1 || !e.asleepSince().IsZero() {
		t.Fatalf("woken %d times", wakes.Load())
	}

	// An open connection keeps it awake however long it lasts.
	idleFor(e, time.Hour)
	if d.sleepIfIdle(e) {
		t.Fatal("asleep while connections are open")
	}
	for release := range releases {
		release()
		release() // releasing twice counts once
	}
	if d.sleepIfIdle(e) {
		t.Fatal("asleep right after the last connection closed")
	}
	idleFor(e, 16*time.Minute)
	if !d.sleepIfIdle(e) {
		t.Fatal("idle again: asleep")
	}
}

func TestIdleSleepOff(t *testing.T) {
	d, e, _ := sleepyEngine(t, 0)
	idleFor(e, 24*time.Hour)
	if d.sleepIfIdle(e) || e.currentController() == nil {
		t.Fatal("idle_sleep 0 never sleeps")
	}
}

func TestIdleSleepSettingChangeRestartsEngine(t *testing.T) {
	d := newTestDaemon(t)
	cfg := d.config()
	cfg.Proxy.IdleSleep = 0
	change, err := d.updateSettings(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !change.restartEngine {
		t.Fatal("changing idle_sleep must restart the engine")
	}
}

func TestIdleSleepOffSkipsMonitor(t *testing.T) {
	d, e, _ := sleepyEngine(t, 0)
	stopped := make(chan struct{})
	done := make(chan struct{})
	go func() {
		d.sleepWhenIdle(e, stopped)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		close(stopped)
		<-done
		t.Fatal("monitor should exit when idle_sleep is disabled")
	}
}

// A tunnel keeps the controller in use until it is closed.
func TestReleasingConnKeepsHalfClose(t *testing.T) {
	released := 0
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		if c, err := tcp.Accept(); err == nil {
			c.Close()
		}
	}()
	raw, err := net.Dial("tcp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn := releasingConn(raw, func() { released++ })
	if _, ok := conn.(interface{ CloseWrite() error }); !ok {
		t.Fatal("half-close must be kept")
	}
	_ = conn.Close()
	if released != 1 {
		t.Fatalf("released %d", released)
	}
}

// A session that cannot reconnect on the new network is dropped and the
// engine woken at once, as the user's Connect does, without waiting for a
// connection (the screen may be off).
func TestFailedReconnectOnNewNetworkConnectsAgain(t *testing.T) {
	d, e, wakes := sleepyEngine(t, 0)
	old := networkSettleSteps
	networkSettleSteps = []time.Duration{0}
	t.Cleanup(func() { networkSettleSteps = old })
	dead := e.currentController()
	d.reconnectOnNewNetwork(e, dead, d.networkChanges.Load(), false)
	if !waitFor(2*time.Second, func() bool { c := e.currentController(); return c != nil && c != dead && wakes.Load() == 1 }) {
		t.Fatalf("not connected again: wakes=%d dead kept=%t", wakes.Load(), e.currentController() == dead)
	}
}

// A new network that routes but blocks Mozilla (each reconnect waits out
// its deadline) gets one direct try with WARP allowed, not five: the session
// is dropped so the next connection wakes the engine, and WARP with it.
// Without WARP every settle step still tries.
func TestSlowFailedReconnectGivesWarpItsTurn(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	warp.SetBinary(bin) // WARP available
	oldSteps, oldAfter, oldReconnect := networkSettleSteps, networkBlockedAfter, reconnectSession
	networkSettleSteps, networkBlockedAfter = []time.Duration{0, 0, 0}, 0
	t.Cleanup(func() {
		networkSettleSteps, networkBlockedAfter, reconnectSession = oldSteps, oldAfter, oldReconnect
		warp.SetBinary("")
	})
	for _, warpOn := range []bool{true, false} {
		d, e, _ := sleepyEngine(t, 0)
		d.cfg.Network.WarpEnabled = warpOn
		calls := 0
		reconnectSession = func(*proxy.Controller) error { calls++; return errors.New("timed out") }
		dead := e.currentController()
		d.reconnectOnNewNetwork(e, dead, d.networkChanges.Load(), false)
		want := 3
		if warpOn {
			want = 1
		}
		if calls != want || e.currentController() == dead {
			t.Fatalf("warp=%t calls=%d want %d kept=%t", warpOn, calls, want, e.currentController() == dead)
		}
		// The connect that follows goes through WARP at once, not directly
		// for a second deadline; on the next network (back to SIM) it does
		// not, nor is WARP remembered as needed for the next 30 minutes.
		if d.directBlockedHere() != warpOn {
			t.Fatalf("warp=%t: blocked directly=%t", warpOn, d.directBlockedHere())
		}
		d.networkChanges.Add(1)
		here := d.operator(context.Background()).key
		if d.directBlockedHere() || d.warpNeededRecently(here) {
			t.Fatalf("warp=%t: on the next network blocked=%t needed=%t", warpOn, d.directBlockedHere(), d.warpNeededRecently(here))
		}
	}
}

// "Always through WARP" on warp_path auto: a new network where WARP did
// not get through only inside Mozilla before (SIM to the modem) gets the
// first connect, the race included, from a stopped WARP: the old session
// and the old network's WARP go, and the engine wakes at once. Where it
// did (the modem to SIM), the session reconnects in place, directly.
func TestWarpAlwaysAutoConnectsAgainOnTheNewNetwork(t *testing.T) {
	d, e, wakes := sleepyEngine(t, 0)
	old := networkSettleSteps
	networkSettleSteps = []time.Duration{0}
	dir := t.TempDir()
	warpDirPath.Store(&dir)
	engine := filepath.Join(t.TempDir(), "aether") // runs, never a tunnel
	if err := os.WriteFile(engine, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	warp.SetBinary(engine)
	oldReconnect := reconnectSession
	t.Cleanup(func() {
		networkSettleSteps, reconnectSession = old, oldReconnect
		endBeside(config.Network{})
		warp.Default.Stop()
		warp.SetBinary("")
		warpActive.Store(false)
		warpDirPath.Store(new(string))
		_ = configureAPIRelay(config.Network{})
	})
	d.cfg.Network.WarpEnabled, d.cfg.Network.WarpAlways = true, true
	if err := configureAPIRelay(d.cfg.Network); err != nil {
		t.Fatal(err)
	}
	var reconnects int
	var directRan []bool // WARP directly ran while the session reconnected
	reconnectSession = func(*proxy.Controller) error {
		reconnects++
		directRan = append(directRan, warp.Default.Address() != "")
		return nil
	}

	// The modem: the old network's WARP carried Mozilla.
	if _, err := warp.Default.Start(dir); err != nil {
		t.Fatal(err)
	}
	warpActive.Store(true)
	dead := e.currentController()
	d.reconnectOnNewNetwork(e, dead, d.networkChanges.Load(), true)
	if reconnects != 0 || warpActive.Load() || warp.Default.Address() != "" || warp.Via.Address() != "" {
		t.Fatalf("old state kept: reconnects=%d active=%t direct=%q via=%q", reconnects, warpActive.Load(), warp.Default.Address(), warp.Via.Address())
	}
	if !waitFor(2*time.Second, func() bool { c := e.currentController(); return c != nil && c != dead && wakes.Load() == 1 }) {
		t.Fatalf("not connected again: wakes=%d", wakes.Load())
	}

	// SIM: WARP got through only inside Mozilla here before. The modem's
	// WARP directly (it carried Mozilla there) goes before the session
	// reconnects: its tunnel on SIM would be kept as SIM's way.
	evasion.NetworkMemory().Ready(dir, d.operator(context.Background()).key, warp.ViaMozilla)
	if _, err := warp.Default.Start(dir); err != nil {
		t.Fatal(err)
	}
	warpActive.Store(true)
	kept := e.currentController()
	d.reconnectOnNewNetwork(e, kept, d.networkChanges.Load(), true)
	if reconnects != 1 || e.currentController() != kept || wakes.Load() != 1 || warp.Via.Address() == "" {
		t.Fatalf("SIM: reconnects=%d kept=%t wakes=%d via=%q", reconnects, e.currentController() == kept, wakes.Load(), warp.Via.Address())
	}
	if len(directRan) != 1 || directRan[0] {
		t.Fatalf("SIM: WARP directly ran during the reconnect: %v", directRan)
	}
}

// A wake that fails because the network changed under it (a first connect
// on the modem, then back to SIM) leaves no wait: the connect on the new
// network starts at once, not after wakeRetryFirst.
func TestWakeFailedByANetworkChangeLeavesNoWait(t *testing.T) {
	d, e, _ := sleepyEngine(t, 0)
	d.wakeHook = nil
	engine := filepath.Join(t.TempDir(), "aether") // runs, never a tunnel
	if err := os.WriteFile(engine, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	warp.SetBinary(engine)
	oldWait := warpReadyWait
	warpReadyWait = 300 * time.Millisecond
	t.Cleanup(func() {
		warpReadyWait = oldWait
		warp.Default.Stop()
		warp.SetBinary("")
		warpActive.Store(false)
		_ = configureAPIRelay(config.Network{})
	})
	d.cfg.Network.WarpEnabled, d.cfg.Network.WarpOnly = true, true
	e.idle.mu.Lock()
	e.controller = nil
	e.idle.mu.Unlock()
	time.AfterFunc(50*time.Millisecond, func() { d.networkChanges.Add(1) })
	if err := d.wake(e, wakeForClient); err == nil {
		t.Fatal("woke without a tunnel")
	}
	if err, wait := e.wakeWait(wakeForClient, time.Now()); err != nil {
		t.Fatalf("waits %s after a failure on the old network", wait)
	}
}

// A wake on a network that is gone ends with it (here WARP alone, which
// would wait warpReadyWait for a tunnel): the next network's connect does
// not wait behind it.
func TestWakeEndsWhenTheNetworkChanges(t *testing.T) {
	d, e, _ := sleepyEngine(t, 0)
	d.wakeHook = nil
	engine := filepath.Join(t.TempDir(), "aether") // runs, never a tunnel
	if err := os.WriteFile(engine, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	warp.SetBinary(engine)
	oldWait := warpReadyWait
	warpReadyWait = 10 * time.Second
	t.Cleanup(func() {
		warpReadyWait = oldWait
		warp.Default.Stop()
		warp.SetBinary("")
		warpActive.Store(false)
		_ = configureAPIRelay(config.Network{})
	})
	d.cfg.Network.WarpEnabled, d.cfg.Network.WarpOnly = true, true
	e.idle.mu.Lock()
	e.controller = nil
	e.idle.mu.Unlock()
	time.AfterFunc(50*time.Millisecond, func() { d.networkChanges.Add(1) })
	start := time.Now()
	if err := d.wake(e, wakeForClient); err == nil {
		t.Fatal("woke without a tunnel")
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the wake outlived the network by %s", took)
	}
}

// A wake reuses the pass it connected with while it has passReuseLeft, with
// no Guardian round (filtered on some networks, which alone sent the wake
// through WARP); a refused or failed session drops it for the next wake.
func TestWakeReusesThePass(t *testing.T) {
	d := newTestDaemon(t)
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := dead.Addr().String()
	_ = dead.Close()
	target, _ := url.Parse("https://" + addr)
	e := &proxyEngine{}
	e.upstream.ProxyURL, e.upstream.Timeout = target, time.Second
	e.upstream.Pass = &guardian.ProxyPassInfo{RawToken: "kept", Claims: guardian.ProxyPassClaims{Exp: time.Now().Add(time.Hour).Unix()}, ReceivedAt: time.Now()}
	_, err = d.reconnectEngine(context.Background(), e)
	if err == nil || !strings.Contains(err.Error(), addr) {
		t.Fatalf("the kept pass was not used for the session: %v", err)
	}
	if e.upstream.Pass != nil {
		t.Fatal("a pass whose session failed was kept")
	}
}
