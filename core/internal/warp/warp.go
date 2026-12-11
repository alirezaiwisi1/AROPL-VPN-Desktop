// Package warp runs the WARP engine: a separate program (Aether) that
// connects to Cloudflare's WARP over MASQUE and offers it as a SOCKS5 proxy
// on loopback. The core sends its connections to Mozilla through that proxy
// (resolver.SetUpstreamProxy), for a network that blocks Mozilla's servers
// but not Cloudflare's: the traffic still leaves through Mozilla, so sites
// see Mozilla's location, not the user's.
//
// The engine is found beside the core's executable (aether, aether.exe), or
// where SetBinary says (Android: libaether.so in the app's native library
// folder). It keeps its identity and the last gateway that worked in its
// own folder, and runs without a terminal, so every question it would ask
// takes its default.
package warp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/netstate"
)

// binary is the engine's path set by SetBinary; empty looks beside the
// core's executable.
var binary atomic.Pointer[string]

// SetBinary sets where the engine is (the phone app passes its native
// library folder's libaether.so).
func SetBinary(path string) { binary.Store(&path) }

// Binary is the engine's path, and whether it is there.
func Binary() (string, bool) {
	path := ""
	if p := binary.Load(); p != nil && *p != "" {
		path = *p
	} else if exe, err := os.Executable(); err == nil {
		name := "aether"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		path = filepath.Join(filepath.Dir(exe), name)
	}
	if path == "" {
		return "", false
	}
	info, err := os.Stat(path)
	return path, err == nil && !info.IsDir()
}

// Available reports whether this build has the engine.
func Available() bool {
	_, ok := Binary()
	return ok
}

// The spacing of restarts after the engine exits: it may have lost its
// gateway, or the network may be gone for a while.
var restartSteps = []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second, time.Minute}

// roundSteps space the rounds in which no way found a gateway (WARP blocked
// on a connected network): longer at the end, as each round scans for minutes.
var roundSteps = []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second, time.Minute, 5 * time.Minute}

// gool is network.warp_gool: WARP's exit through a second, WireGuard, hop
// inside the MASQUE tunnel ("--gool"), so it is not in the user's country.
var gool atomic.Bool

// SetGool sets whether the engine runs gool from its next start, and
// reports whether that changed.
func SetGool(on bool) bool { return gool.Swap(on) != on }

// engineArgs are the engine's arguments for a run the way w on addr.
func engineArgs(addr string, w evasion.Tunnel) []string {
	// HTTP/2 over TCP: networks that block Mozilla's servers tend to block
	// QUIC too. Gool's outer hop is MASQUE, so --h2 and the way's own
	// arguments still apply to it.
	proto := "--masque"
	if gool.Load() {
		proto = "--gool"
	}
	return append([]string{proto, "--h2", "--bind", addr}, w.Args...)
}

// DefaultPort is the engine's SOCKS5 port when it is free; another free
// one otherwise.
const DefaultPort = 10830

// The ways the engine reaches WARP's gateways (evasion.Tunnels) are the
// build's profile's, the engine's own way alone by default. A network that
// answers no gateway one way is tried the next way (supervise), and the
// way that worked is kept per network by the profile (evasion.Networks).

// wayIndex is the index of the way named name in ways; the first for an
// unknown one.
func wayIndex(ways []evasion.Tunnel, name string) int {
	for i, w := range ways {
		if w.Name == name {
			return i
		}
	}
	return 0
}

// noGatewayLine is what the engine logs when a whole scan found no gateway
// that answers; it then scans again the same way, forever.
const noGatewayLine = "no usable MASQUE gateway found"

// keptLines is how many of the engine's last log lines are kept for the
// app's WARP page.
const keptLines = 60

// Engine is one running WARP engine.
type Engine struct {
	mu     sync.Mutex
	dir    string
	addr   string
	cancel context.CancelFunc
	done   chan struct{}
	ready  atomic.Bool
	// lostAt is when the engine last had no tunnel: started, or the tunnel
	// lost (Unix nanoseconds; NotReadyFor).
	lostAt atomic.Int64
	// ways are the ways this run of the engine has, and way the index of
	// the one it runs with now.
	ways atomic.Pointer[[]evasion.Tunnel]
	way  atomic.Int32

	// info is what the engine's log said of its tunnel, and its last
	// lines (guarded by infoMu).
	infoMu sync.Mutex
	info   Info
}

// Info is what the engine's log said of its tunnel, for the app's WARP
// page: the gateway, where WARP's own exit is, and the last lines.
type Info struct {
	// Gateway is the Cloudflare address the tunnel goes to.
	Gateway string `json:"gateway,omitempty"`
	// Exit is WARP's own exit as the engine reports it ("IR via FRA,
	// 384ms to cloudflare"); the traffic then goes on to Mozilla. Colo is
	// its Cloudflare data center ("FRA") and Latency the time to it
	// ("384ms"), read from it.
	Exit string `json:"exit,omitempty"`
	Colo string `json:"colo,omitempty"`
	// ColoCity is Colo's city ("Frankfurt"), when known (ColoOf).
	ColoCity string   `json:"colo_city,omitempty"`
	Latency  string   `json:"latency,omitempty"`
	Lines    []string `json:"lines"`
}

// Info returns what the engine's log said, with its last lines.
func (e *Engine) Info() Info {
	e.infoMu.Lock()
	defer e.infoMu.Unlock()
	out := e.info
	out.Lines = append([]string{}, e.info.Lines...)
	return out
}

// ClearLines forgets the engine's log lines (the app's WARP page clears
// them); what was read from them stays.
func (e *Engine) ClearLines() {
	e.infoMu.Lock()
	e.info.Lines = nil
	e.infoMu.Unlock()
}

func (e *Engine) noteLine(at time.Time, msg string) {
	e.infoMu.Lock()
	defer e.infoMu.Unlock()
	if i := strings.Index(msg, "using cloudflare edge "); i >= 0 {
		e.info.Gateway = strings.TrimSpace(msg[i+len("using cloudflare edge "):])
	}
	if rest, ok := exitOf(msg); ok {
		if j := strings.Index(rest, ", "); j >= 0 {
			rest = rest[j+2:] // the address is WARP's, not the user's exit
		}
		e.info.Exit = rest
		// "IR via FRA, 384ms to cloudflare, warp on"
		for _, part := range strings.Split(rest, ", ") {
			if _, colo, ok := strings.Cut(part, " via "); ok {
				e.info.Colo = strings.TrimSpace(colo)
				e.info.ColoCity = ""
				if c, ok := ColoOf(e.info.Colo); ok {
					e.info.ColoCity = c.City
				}
			}
			if ms, ok := strings.CutSuffix(part, " to cloudflare"); ok {
				e.info.Latency = strings.TrimSpace(ms)
			}
		}
	}
	e.info.Lines = append(e.info.Lines, at.Format("15:04:05")+" "+msg)
	if len(e.info.Lines) > keptLines {
		e.info.Lines = e.info.Lines[len(e.info.Lines)-keptLines:]
	}
}

// exitOf is what follows "masque exit: " or "gool exit: " in msg.
func exitOf(msg string) (string, bool) {
	for _, p := range []string{"masque exit: ", "gool exit: "} {
		if i := strings.Index(msg, p); i >= 0 {
			return msg[i+len(p):], true
		}
	}
	return "", false
}

// Default is the process's engine.
var Default = &Engine{}

// Via is the engine run through Mozilla (StartVia), beside Default: the
// Telegram calls switch may race the two ways (service.raceWarp).
var Via = &Engine{}

// onReady runs, in its own goroutine, each time the engine has a tunnel
// (SetOnReady).
var onReady atomic.Pointer[func(*Engine)]

// networkLost counts the times the network went away (NoteNetworkLost).
var networkLost atomic.Uint64

// NoteNetworkLost says the network went away: a search that found no
// gateway meanwhile does not move on to the next way, which would then be
// kept for a network it does not fit.
func NoteNetworkLost() { networkLost.Add(1) }

// SetOnReady sets what runs each time an engine has a tunnel, with that
// engine: the core keeps the gateway that worked for the network's operator
// then.
func SetOnReady(f func(*Engine)) { onReady.Store(&f) }

// Way is the name of the way the engine reaches WARP's gateways now
// (evasion.Tunnel.Name).
func (e *Engine) Way() string {
	ways := e.ways.Load()
	if ways == nil {
		return ""
	}
	return (*ways)[e.way.Load()].Name
}

// Start is StartWith the first way.
func (e *Engine) Start(dir string) (string, error) { return e.StartWith(dir, "") }

// StartWith runs the engine with its data in dir, unless it already runs
// there, and returns its SOCKS5 address at once; Ready says when it
// carries traffic. It starts with the way named first (one that worked on
// this network's operator before; "" for the lightest), and goes on to the
// next ways when no gateway answers. The engine is restarted when it
// exits, until Stop.
func (e *Engine) StartWith(dir, first string) (string, error) {
	return e.start(dir, first, "")
}

// ViaMozilla is the way of StartVia.
const ViaMozilla = evasion.ViaMozilla

// StartVia is StartWith one way only: the engine dials its gateways through
// the SOCKS5 proxy upstream (the core's own to Mozilla, never routed, so no
// loop). A run started the other way is stopped first.
func (e *Engine) StartVia(dir, upstream string) (string, error) {
	return e.start(dir, "", upstream)
}

func (e *Engine) start(dir, first, upstream string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cancel != nil && e.dir == dir && (e.Way() == ViaMozilla) == (upstream != "") {
		return e.addr, nil
	}
	if e.cancel != nil {
		e.stopLocked()
	}
	bin, ok := Binary()
	if !ok {
		return "", errors.New("the WARP engine is not part of this build")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	// Via never takes DefaultPort: Default may be starting beside it, and
	// pickPort frees the port before the engine binds it.
	addr, err := pickPort(upstream == "")
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.dir, e.addr, e.cancel = dir, addr, cancel
	e.done = make(chan struct{})
	e.ready.Store(false)
	e.lostAt.Store(time.Now().UnixNano())
	ways := Ways()
	if upstream != "" {
		ways = []evasion.Tunnel{{Name: ViaMozilla, Args: []string{"--upstream", "socks5://" + upstream}}}
	}
	start := wayIndex(ways, first)
	e.ways.Store(&ways)
	e.way.Store(int32(start))
	go e.supervise(ctx, bin, dir, addr, ways, start, e.done)
	if upstream != "" {
		logx.Info("WARP through Mozilla: starting the engine socks=%s transport=MASQUE over HTTP/2 (TCP) upstream=socks5://%s", addr, upstream)
	} else if start > 0 {
		logx.Info("WARP: starting the engine socks=%s way=%s", addr, ways[start].Name)
	} else {
		logx.Info("WARP: starting the engine socks=%s", addr)
	}
	return addr, nil
}

// Ways are the ways the engine tries at its next start: evasion.Tunnels,
// without IPv6 for gool.
func Ways() []evasion.Tunnel {
	ways := evasion.Tunnels()
	if gool.Load() {
		// shortcut: gool with -6 is untried, so gool goes without the IPv6 way; add it back once seen working.
		ways = slices.DeleteFunc(ways, func(w evasion.Tunnel) bool { return w.Name == evasion.IPv6 })
	}
	return ways
}

// Stop ends the engine and waits for it to exit.
func (e *Engine) Stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopLocked()
}

func (e *Engine) stopLocked() {
	if e.cancel == nil {
		return
	}
	e.cancel()
	<-e.done
	e.cancel, e.addr, e.dir = nil, "", ""
	e.setReady(false)
	logx.Info("WARP: engine stopped")
}

// Address is the engine's SOCKS5 address while it runs; "" otherwise.
func (e *Engine) Address() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.addr
}

// Ready reports whether the engine has a working tunnel now.
func (e *Engine) Ready() bool { return e.ready.Load() }

// setReady says whether the engine has a tunnel, noting when it lost one.
func (e *Engine) setReady(ready bool) {
	if e.ready.Swap(ready) && !ready {
		e.lostAt.Store(time.Now().UnixNano())
	}
}

// NotReadyFor is how long the engine has been without a tunnel (since it
// started, or lost the last one); 0 while it has one.
func (e *Engine) NotReadyFor() time.Duration {
	if e.Ready() {
		return 0
	}
	return time.Since(time.Unix(0, e.lostAt.Load()))
}

// errStopped is WaitReady's answer once the engine no longer runs.
var errStopped = errors.New("the WARP engine is not running")

// WaitReady waits until the engine has a working tunnel now, or ctx ends,
// or the engine is stopped: a Stop ends it even when StartWith follows
// (it may look between the two).
func (e *Engine) WaitReady(ctx context.Context) error {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		e.mu.Lock()
		running, done := e.cancel != nil, e.done
		e.mu.Unlock()
		if !running {
			return errStopped
		}
		if e.Ready() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done: // stopped: a newer run, if any, is looked at above
		case <-tick.C:
		}
	}
}

// supervise runs the engine, again after each exit, until ctx ends. When
// no gateway answers one way, the next way is tried at once; when none
// answers any way, the round starts again after a wait.
func (e *Engine) supervise(ctx context.Context, bin, dir, addr string, ways []evasion.Tunnel, way int, done chan struct{}) {
	defer close(done)
	tried := 0  // ways tried in this round without a gateway
	rounds := 0 // rounds in a row in which no way found a gateway
	// kept is the way remembered or last ready (0: the first): when it
	// finds no gateway the first way is next, and kept is skipped for the
	// rest of the round.
	kept := way
	for attempt := 0; ctx.Err() == nil; attempt++ {
		if !waitNetwork(ctx) {
			return
		}
		e.way.Store(int32(way))
		started := time.Now()
		lost := networkLost.Load()
		end, err := e.run(ctx, bin, dir, addr, ways[way])
		e.setReady(false)
		if ctx.Err() != nil {
			return
		}
		if end.ready {
			tried, rounds, kept = 0, 0, way
		}
		if end.noGateway && (networkLost.Load() != lost || netstate.ReportedDown()) {
			// The network went away during the search: no gateway could
			// answer any way, and this one is tried again.
			wait := restartSteps[min(attempt, len(restartSteps)-1)]
			logx.Warn("WARP: no gateway answered while the network was away; trying way=%s again in %s", ways[way].Name, wait)
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			continue
		}
		if end.noGateway {
			tried++
			next := (way + 1) % len(ways)
			if kept > 0 && way == kept {
				next = 0
			} else if kept > 0 && next == kept {
				next = (next + 1) % len(ways)
			}
			if tried < len(ways) {
				logx.Warn("WARP: no gateway answers way=%s; trying way=%s", ways[way].Name, ways[next].Name)
				way, attempt = next, -1
				continue
			}
			tried, way, kept = 0, next, 0
			rounds++
			wait := roundSteps[min(rounds-1, len(roundSteps)-1)]
			logx.Warn("WARP: no gateway answers any way; trying again in %s", wait)
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			continue
		}
		if time.Since(started) > 5*time.Minute {
			attempt = 0 // it ran for a while: start over from the quick steps
		}
		wait := restartSteps[min(attempt, len(restartSteps)-1)]
		logx.Warn("WARP: the engine exited; starting it again in %s err=%s", wait, logx.Err(err))
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// networkPoll is how often a run waiting for the phone's network looks again.
var networkPoll = time.Second

// waitNetwork waits while the phone reports no network: a run then has
// nothing to reach. False when ctx ends first.
func waitNetwork(ctx context.Context) bool {
	if !netstate.ReportedDown() {
		return true
	}
	logx.Info("WARP: waiting for a network before starting the engine again")
	for netstate.ReportedDown() {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(networkPoll):
		}
	}
	return true
}

// engineTuning is how every run of the engine is set:
//   - the last gateway that worked is tried first, without a scan;
//   - a scan stops at the first gateway that answers ("turbo", 45 s at
//     most), not at a 120 s deadline to pick the fastest of several: after a
//     lost tunnel the connections wait for it, and a way that finds nothing
//     gives the next way its turn sooner (measured: 25 and 34 s to a tunnel
//     against 33 and 68 s).
//
// The keepalive keeps the engine's own timing (15 s, 20 s for the answer):
// a shorter one (10 s, 15 s) ended tunnels on Irancell every 20-30 s.
var engineTuning = []string{
	"AETHER_QUICK_RECONNECT=1",
	"AETHER_SCAN=turbo",
}

// runEnd is how one run of the engine ended.
type runEnd struct {
	// ready: it had a tunnel at some point.
	ready bool
	// noGateway: a whole scan found no gateway, and the run was ended to
	// try the next way.
	noGateway bool
}

// run runs the engine once, the way w, and returns when it exits, or once
// a scan found no gateway that answers (which ends it).
func (e *Engine) run(ctx context.Context, bin, dir, addr string, w evasion.Tunnel) (runEnd, error) {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(runCtx, bin, engineArgs(addr, w)...)
	cmd.Dir = dir
	cmd.Env = engineEnv(bin, append(append([]string{}, engineTuning...), w.Env...)...)
	hideWindow(cmd)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return runEnd{}, err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return runEnd{}, fmt.Errorf("starting %s: %w", filepath.Base(bin), err)
	}
	// Its own process: a log that ends here shows where a phone that ends
	// apps with child processes ended this one.
	logx.Info("WARP: engine process started pid=%d way=%s", cmd.Process.Pid, w.Name)
	var end runEnd
	e.follow(out, addr, func() {
		end.ready = true
	}, func() {
		end.noGateway = true
		cancel()
	})
	err = cmd.Wait()
	if end.noGateway {
		err = nil
	}
	return end, err
}

// engineEnv is the environment the engine runs in, with extra.
func engineEnv(bin string, extra ...string) []string {
	env := append(os.Environ(), "NO_COLOR=1")
	if runtime.GOOS == "android" {
		// libaether.so needs libc++_shared.so from the same folder.
		env = append(env, "LD_LIBRARY_PATH="+filepath.Dir(bin))
	}
	return append(env, extra...)
}

// follow reads the engine's log until it ends: the lines that say what
// happened go to the core's log, the rest to the verbose one. Only the
// listener on addr is ready: gool opens one of its own on the way.
func (e *Engine) follow(r io.Reader, addr string, markReady, noGateway func()) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(stripANSI(scanner.Text()))
		if line == "" {
			continue
		}
		msg := engineMessage(line)
		e.noteLine(time.Now(), msg)
		// The core's log gets what matters: ready, the gateway, WARP's exit,
		// a lost tunnel, and errors. The rest (every address a search
		// tries) is on the app's WARP page and in the verbose log.
		switch {
		case strings.HasSuffix(msg, "socks5 server listening on "+addr):
			e.setReady(true)
			markReady()
			if w := e.Way(); e.way.Load() > 0 {
				logx.Info("WARP: ready way=%s %s", w, msg)
			} else {
				logx.Info("WARP: ready %s", msg)
			}
			if f := onReady.Load(); f != nil && *f != nil {
				go (*f)(e)
			}
		case strings.Contains(msg, noGatewayLine):
			logx.Warn("WARP: %s", msg)
			noGateway()
		case strings.Contains(line, "tunnel ended"), strings.Contains(line, "reconnecting"):
			e.setReady(false)
			logx.Warn("WARP: %s", msg)
		case strings.Contains(line, " ERROR "), e == Via && strings.Contains(line, " WARN "),
			strings.Contains(msg, "no usable"), strings.Contains(msg, "deadline reached"):
			logx.Warn("WARP: %s", msg)
		case strings.Contains(msg, "selected MASQUE gateway"), strings.Contains(msg, "MASQUE transport:"), strings.Contains(msg, "masque exit:"), strings.Contains(msg, "gool exit:"),
			strings.Contains(msg, "still works; skipping scan"):
			logx.Info("WARP: %s", msg)
		default:
			logx.Debug("WARP: %s", msg)
		}
	}
	if err := scanner.Err(); err != nil {
		// A line over the buffer stops the scanner; the engine must still
		// be able to write, or it blocks on a full pipe and never exits.
		logx.Warn("WARP: log not read further err=%s", logx.Err(err))
		io.Copy(io.Discard, r)
	}
}

// engineMessage drops the engine's own timestamp and module from a line:
// "[2026-11-30T17:05:05Z INFO  aether::socks] [+] socks5 ..." is "[+] socks5 ...".
func engineMessage(line string) string {
	if strings.HasPrefix(line, "[") {
		if i := strings.Index(line, "] "); i > 0 {
			return strings.TrimSpace(line[i+2:])
		}
	}
	return line
}

// stripANSI drops terminal colour codes.
func stripANSI(s string) string {
	if !strings.Contains(s, "\x1b[") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && (s[j] < '@' || s[j] > '~') {
				j++
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// pickPort picks DefaultPort on loopback when it is free, another free
// port otherwise.
func pickPort(defaultFirst bool) (string, error) {
	addrs := []string{fmt.Sprintf("127.0.0.1:%d", DefaultPort), "127.0.0.1:0"}
	if !defaultFirst {
		addrs = addrs[1:]
	}
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		addr = ln.Addr().String()
		_ = ln.Close()
		return addr, nil
	}
	return "", errors.New("no free port on loopback for the WARP engine")
}
