package warp

import (
	"io"
	"strings"
	"testing"

	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
	"time"
)

// The engine's own timestamp, module and colours go; what it says stays.
func TestEngineMessage(t *testing.T) {
	line := stripANSI("\x1b[2m[2026-11-30T17:05:05.344Z \x1b[32mINFO \x1b[0m aether::socks] [+] socks5 server listening on 127.0.0.1:10830")
	if got := engineMessage(line); got != "[+] socks5 server listening on 127.0.0.1:10830" {
		t.Fatalf("got %q", got)
	}
	if got := engineMessage("plain text"); got != "plain text" {
		t.Fatalf("got %q", got)
	}
}

// The gateway and WARP's own exit are read from the log, without WARP's
// address; only the last lines are kept.
func TestNoteLine(t *testing.T) {
	var e Engine
	at := time.Date(2026, 11, 30, 21, 5, 20, 0, time.UTC)
	e.noteLine(at, "[+] using cloudflare edge 162.159.199.188:443")
	e.noteLine(at, "[+] masque exit: 104.28.214.161, IR via FRA, 384ms to cloudflare, warp on")
	info := e.Info()
	if info.Gateway != "162.159.199.188:443" {
		t.Fatalf("gateway %q", info.Gateway)
	}
	if info.Exit != "IR via FRA, 384ms to cloudflare, warp on" || strings.Contains(info.Exit, "104.28") {
		t.Fatalf("exit %q", info.Exit)
	}
	if info.Colo != "FRA" || info.Latency != "384ms" {
		t.Fatalf("colo %q latency %q", info.Colo, info.Latency)
	}
	for i := 0; i < keptLines+10; i++ {
		e.noteLine(at, "line")
	}
	if got := len(e.Info().Lines); got != keptLines {
		t.Fatalf("%d lines kept", got)
	}
}

// The default port when it is free.
func TestPickPort(t *testing.T) {
	addr, err := pickPort(true)
	if err != nil || !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("%q %v", addr, err)
	}
}

// A scan that found no gateway ends the run, so the next way is tried; a
// tunnel says the run was ready.
func TestFollowSignals(t *testing.T) {
	var e Engine
	ready, none := 0, 0
	// gool logs its inner port first; only the engine's own address is ready.
	lines := "[2026-12-01T08:59:59Z INFO  gool] socks5 server listening on 127.0.0.1:38137\n" +
		"[2026-12-01T09:00:00Z INFO  aether::socks] [+] socks5 server listening on 127.0.0.1:10830\n" +
		"[2026-12-01T09:01:00Z WARN  aether::modes::masque] [-] no usable MASQUE gateway found: scan found nothing; rescanning shortly\n"
	e.follow(strings.NewReader(lines), "127.0.0.1:10830", func() { ready++ }, func() { none++ })
	if ready != 1 || none != 1 {
		t.Fatalf("ready=%d noGateway=%d", ready, none)
	}
}

// A line longer than the scanner's buffer does not leave the rest of the
// output unread: the engine writing to the pipe must never block.
func TestFollowDrainsAfterAHugeLine(t *testing.T) {
	var e Engine
	r, w := io.Pipe()
	done := make(chan struct{})
	go func() { e.follow(r, "", func() {}, func() {}); close(done) }()
	w.Write([]byte(strings.Repeat("x", 2<<20) + "\n"))
	if _, err := w.Write([]byte("more output\n")); err != nil {
		t.Fatal(err)
	}
	w.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("follow stopped reading")
	}
}

// A way is found by its name; an unknown or empty name is the first way.
func TestWayIndex(t *testing.T) {
	ways := []evasion.Tunnel{{Name: "plain"}, {Name: "other"}}
	if wayIndex(ways, "") != 0 || wayIndex(ways, "gone") != 0 || wayIndex(ways, "other") != 1 {
		t.Fatal("wayIndex")
	}
	// Every profile has a way, the engine's own at least.
	if got := evasion.Tunnels(); len(got) == 0 || got[0].Name == "" {
		t.Fatalf("the profile's ways: %+v", got)
	}
}

// The upstream URL and its password never reach an error.
func TestLastLineHides(t *testing.T) {
	out := "[2026-12-01T09:00:00Z ERROR aether] [-] register through socks5://u:secret@127.0.0.1:10810 failed: secret refused\n"
	got := lastLine(out, "socks5://u:secret@127.0.0.1:10810", "secret")
	if strings.Contains(got, "secret") || !strings.HasPrefix(got, "[-] register through <hidden> failed") {
		t.Fatalf("%q", got)
	}
}

// A data center's code names its city and country; the engine's exit line
// gives the city too.
func TestColo(t *testing.T) {
	if c, ok := ColoOf(" fra "); !ok || c.City != "Frankfurt" || c.Country != "DE" {
		t.Fatalf("FRA: %+v %t", c, ok)
	}
	if _, ok := ColoOf("XYZ"); ok {
		t.Fatal("an unknown code")
	}
	var e Engine
	e.noteLine(time.Now(), "[+] masque exit: 104.28.214.161, IR via AMS, 368ms to cloudflare, warp on")
	if info := e.Info(); info.Colo != "AMS" || info.ColoCity != "Amsterdam" {
		t.Fatalf("%+v", info)
	}
}
