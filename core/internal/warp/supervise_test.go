package warp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
	"github.com/armanlife/arman-vpn-client/core/internal/netstate"
)

// fakeEngine makes this test binary stand in for the engine: run with it
// set, it says no gateway answers after a moment, as a whole failed scan
// does, and waits to be ended.
const fakeEngine = "ARMAN_VPN_TEST_FAKE_WARP"

func TestMain(m *testing.M) {
	bind := ""
	for i, a := range os.Args[:len(os.Args)-1] {
		if a == "--bind" {
			bind = os.Args[i+1]
		}
	}
	switch os.Getenv(fakeEngine) {
	case "no-gateway":
		fmt.Println("args: " + strings.Join(os.Args[1:], " "))
		time.Sleep(300 * time.Millisecond)
		fmt.Println("[2026-12-02T12:00:00Z WARN  aether::masque] [-] no usable MASQUE gateway found: test")
		time.Sleep(time.Minute)
		os.Exit(0)
	case "ready-lost": // a tunnel at 300 ms, lost at 600 ms
		time.Sleep(300 * time.Millisecond)
		fmt.Println("[x INFO  aether::socks] [+] socks5 server listening on 127.0.0.1:1") // gool's own, not the bind
		fmt.Println("[x INFO  aether::socks] [+] socks5 server listening on " + bind)
		time.Sleep(300 * time.Millisecond)
		fmt.Println("[x WARN  aether::masque] [-] MASQUE tunnel ended: test; reconnecting")
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// superviseWay runs supervise on the fake engine with two ways, calls
// during while the first scan runs, and returns the way the engine is on
// a moment after that scan failed.
func superviseWay(t *testing.T, during func()) int32 {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeEngine, "no-gateway")
	ways := []evasion.Tunnel{{Name: "plain"}, {Name: "fragment"}}
	e := &Engine{}
	e.ways.Store(&ways)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go e.supervise(ctx, bin, t.TempDir(), "127.0.0.1:1", ways, 0, done)
	time.Sleep(100 * time.Millisecond)
	during()
	time.Sleep(time.Second) // the scan fails at 300 ms; the next way would start at once
	way := e.way.Load()
	cancel()
	<-done
	return way
}

// A scan that found no gateway moves on to the next way, unless the
// network went away meanwhile: then the same way is tried again.
func TestSuperviseWayAfterNetworkLoss(t *testing.T) {
	if way := superviseWay(t, func() {}); way != 1 {
		t.Fatalf("no gateway on a steady network: way %d, want the next one", way)
	}
	if way := superviseWay(t, NoteNetworkLost); way != 0 {
		t.Fatalf("no gateway while the network was away: way %d, want the same one", way)
	}
}

// superviseLines runs supervise on the fake engine (no gateway, two ways)
// for d and returns how many of its log lines came, one per run.
func superviseLines(t *testing.T, before func(), d time.Duration) int {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeEngine, "no-gateway")
	ways := []evasion.Tunnel{{Name: "plain"}, {Name: "fragment"}}
	e := &Engine{}
	e.ways.Store(&ways)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go e.supervise(ctx, bin, t.TempDir(), "127.0.0.1:1", ways, 0, done)
	before()
	time.Sleep(d)
	cancel()
	<-done
	n := 0
	for _, l := range e.Info().Lines {
		if strings.Contains(l, noGatewayLine) {
			n++
		}
	}
	return n
}

// With several ways, rounds that found no gateway wait longer each time
// (they stayed at the first step).
func TestSuperviseBacksOffRounds(t *testing.T) {
	old := roundSteps
	roundSteps = []time.Duration{10 * time.Millisecond, 5 * time.Second}
	t.Cleanup(func() { roundSteps = old })
	// Two rounds of two runs (300 ms each), then a 5 s wait.
	if n := superviseLines(t, func() {}, 2500*time.Millisecond); n > 4 {
		t.Fatalf("%d runs in 2.5 s; the second round's wait was skipped", n)
	}
}

// While the phone reports no network, the engine is not started again.
func TestSuperviseWaitsForNetwork(t *testing.T) {
	oldPoll := networkPoll
	networkPoll = 20 * time.Millisecond
	t.Cleanup(func() { networkPoll = oldPoll; netstate.Report(true) })
	netstate.Report(false)
	if n := superviseLines(t, func() {}, time.Second); n != 0 {
		t.Fatalf("%d runs while the network is down", n)
	}
	if n := superviseLines(t, func() { time.Sleep(100 * time.Millisecond); netstate.Report(true) }, time.Second); n == 0 {
		t.Fatal("no run once the network is back")
	}
}

// startFake starts e on the fake engine in mode.
func startFake(t *testing.T, e *Engine, mode string) {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeEngine, mode)
	SetBinary(bin)
	t.Cleanup(func() { e.Stop(); SetBinary("") })
	if _, err := e.StartWith(t.TempDir(), ""); err != nil {
		t.Fatal(err)
	}
}

// waitReadyAsync runs WaitReady with a 3 s bound and gives its answer.
func waitReadyAsync(e *Engine) chan error {
	ch := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		ch <- e.WaitReady(ctx)
	}()
	return ch
}

// WaitReady ends when the engine is stopped, waits on a restarted one, and
// answers only while there is a tunnel now.
func TestWaitReady(t *testing.T) {
	e := &Engine{}
	startFake(t, e, "no-gateway")
	ch := waitReadyAsync(e)
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	e.Stop()
	if err := <-ch; !errors.Is(err, errStopped) || time.Since(start) > time.Second {
		t.Fatalf("stopped: %v after %s", err, time.Since(start))
	}

	e = &Engine{}
	startFake(t, e, "ready-lost")
	time.Sleep(100 * time.Millisecond)
	dir := t.TempDir()
	e.Stop()
	if _, err := e.StartWith(dir, ""); err != nil {
		t.Fatal(err)
	}
	// A waiter woken by the Stop may look before StartWith (errStopped):
	// only one that starts after the restart is sure to wait on it.
	if err := <-waitReadyAsync(e); err != nil {
		t.Fatalf("restarted: %v", err)
	}

	time.Sleep(700 * time.Millisecond) // the tunnel is lost by now
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := e.WaitReady(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lost tunnel: %v", err)
	}
	if e.NotReadyFor() <= 0 {
		t.Fatal("NotReadyFor while without a tunnel")
	}
}

// The built-in ladder is plain, fragment, sni, chatgpt, chatgpt-fragment,
// ipv6 with those flags. A start on the way remembered for the network that
// finds no gateway drops back to plain (with today's arguments exactly),
// then the rest of the ladder.
func TestSuperviseLadderFromRemembered(t *testing.T) {
	dir := t.TempDir()
	mem := evasion.NetworkMemory()
	mem.Ready(dir, "net-a", "fragment")
	first := mem.Start(dir, "net-a")
	// An unseen network starts on the way that worked last anywhere.
	if first != "fragment" || mem.Start(dir, "net-b") != "fragment" {
		t.Fatalf("remembered %q", first)
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeEngine, "no-gateway")
	SetBinary(bin)
	e := &Engine{}
	t.Cleanup(func() { e.Stop(); SetBinary("") })
	addr, err := e.StartWith(dir, first)
	if err != nil {
		t.Fatal(err)
	}
	if e.Way() != "fragment" {
		t.Fatalf("started on %q", e.Way())
	}
	time.Sleep(2500 * time.Millisecond) // six runs of 300 ms, then a 2 s wait
	e.Stop()
	var runs []string
	for _, l := range e.Info().Lines {
		if _, args, ok := strings.Cut(l, "args: "); ok {
			runs = append(runs, args)
		}
	}
	plain := "--masque --h2 --bind " + addr
	want := []string{plain + " --fragment", plain, plain + " --fragment --masque-sni consumer-masque.cloudflareclient.com",
		plain + " --masque-sni chatgpt.com", plain + " --fragment --masque-sni chatgpt.com", plain + " -6"}
	if fmt.Sprint(runs) != fmt.Sprint(want) {
		t.Fatalf("ladder:\n got %q\nwant %q", runs, want)
	}
	// Gool, off by default, swaps --masque alone.
	if !SetGool(true) {
		t.Fatal("gool was on by default")
	}
	defer SetGool(false)
	if a := engineArgs("127.0.0.1:1", evasion.Tunnel{}); strings.Join(a, " ") != "--gool --h2 --bind 127.0.0.1:1" {
		t.Fatalf("gool args %q", a)
	}
	// Gool goes without the IPv6 way, its other ways in their places.
	if _, err := e.StartWith(dir, ""); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, w := range *e.ways.Load() {
		names = append(names, w.Name)
	}
	if got := strings.Join(names, " "); got != "plain fragment sni chatgpt chatgpt-fragment" {
		t.Fatalf("gool ways %q", got)
	}
}
