package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/tun"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// WARP through Mozilla, on "always through WARP" (the Telegram group calls
// switch) where WARP's gateways are blocked but Mozilla gets through
// (Hamrah-e Aval): Mozilla connects directly, and WARP's tunnel runs inside
// Mozilla's (warp.StartVia) for what only WARP carries, the routing rules'
// WARP sites and the UDP Mozilla does not (calls). Mozilla itself never goes
// through it.

// warpBeside is set while that tunnel is up (besideOn) and carries them;
// besideEngine is its engine: warp.Via, or warp.Default when a race found
// WARP's gateways directly first while Mozilla answers directly too.
var (
	warpBeside   atomic.Bool
	besideEngine atomic.Pointer[warp.Engine]
)

// beside reports whether a WARP tunnel beside Mozilla's direct session now
// carries the WARP sites and calls.
func beside() bool {
	e := besideEngine.Load()
	return warpBeside.Load() && e != nil && e.Address() != ""
}

// besideOn sends the WARP sites and calls through e's tunnel, Mozilla
// staying direct; WARP through Mozilla is kept for the network.
func (d *Daemon) besideOn(e *warp.Engine) {
	besideEngine.Store(e)
	if warpBeside.Swap(true) {
		return
	}
	if e == warp.Via {
		evasion.NetworkMemory().Ready(warpDir(), d.operator(context.Background()).key, warp.ViaMozilla)
	}
	if err := configureAPIRelay(d.config().Network); err != nil {
		logx.Warn("WARP: routing through it failed err=%s", logx.Err(err))
	}
	if e == warp.Via {
		logx.Info("WARP through Mozilla is up: the WARP sites and calls go through it")
	} else {
		logx.Info("WARP is up directly beside Mozilla: the WARP sites and calls go through it")
	}
}

// warpRacing is set while settleRace picks the engine beside Mozilla;
// warpRaceGen counts races, so an older one's end leaves a newer alone.
var (
	warpRacing  atomic.Bool
	warpRaceGen atomic.Uint64
)

// warpRacePoll is how often a race looks at the two engines. Tests change it.
var warpRacePoll = 100 * time.Millisecond

// raceWarp is "always through WARP" on network.warp_path auto: WARP's
// gateways directly and, once Mozilla answers directly, WARP through
// Mozilla too; the first with a tunnel carries the calls, the other stops.
// Mozilla's direct session is returned at once (the engine through Mozilla
// needs it installed to reach anything). When Mozilla does not answer
// directly, it waits for WARP and returns nil, nil: the caller then reaches
// Mozilla through WARP.
func (d *Daemon) raceWarp(ctx context.Context, n config.Network, connect func(context.Context) (*proxy.Controller, error)) (*proxy.Controller, error) {
	change := d.networkChanges.Load()
	endBeside(n)
	logx.Info("WARP: path=auto: racing WARP directly and WARP through Mozilla")
	if _, err := d.startWarp(ctx); err != nil {
		logx.Warn("WARP: %s", logx.Err(err))
	}
	started := time.Now()
	// WARP got a tunnel directly on this network before (the modem): it has
	// warpBesideAfter to itself, as a direct try for Mozilla may wait out
	// its deadline there, and the race could not go on until it ends.
	if way := evasion.Remembered(warpDir(), d.operator(ctx).key); way != "" && way != warp.ViaMozilla {
		logx.Info("WARP race: WARP got through directly here before way=%s; it goes first", way)
		if d.useWarp(ctx, n, warpBesideAfter) {
			return nil, nil
		}
		if ctx.Err() != nil {
			return nil, &proxy.WarpError{Err: ctx.Err()}
		}
	}
	controller, err := connect(proxy.OneGuardianRound(ctx))
	if err != nil {
		logx.Info("WARP race: Mozilla did not connect directly; WARP directly alone err=%s", logx.Err(err))
		if ctx.Err() != nil || !d.useWarp(ctx, n, max(warpReadyWait-time.Since(started), time.Second)) {
			return nil, &proxy.WarpError{Err: errors.New("WARP did not connect")}
		}
		return nil, nil
	}
	var unproven time.Time // WARP directly's last tunnel that carried nothing
	if warp.Default.Ready() {
		if !warpCarries(warp.Default) {
			unproven = time.Now() // not proved again at once, while WARP through Mozilla may win
		} else if d.networkChanges.Load() == change {
			logx.Info("WARP race: won by WARP directly (ready before Mozilla)")
			d.besideOn(warp.Default)
			return controller, nil
		}
	}
	gen := warpRaceGen.Add(1)
	warpRacing.Store(true)
	d.startBeside(true)
	go d.settleRace(gen, change, unproven, warpReadyWait, warpRacePoll, warpCarries) // read here: tests change them
	return controller, nil
}

// settleRace waits for the first of the two engines with a tunnel, takes it
// beside Mozilla and stops the other; it ends without a choice when the
// network, the mode, or a newer race takes over. Neither in warpReadyWait:
// WARP through Mozilla searches on alone, as on network.warp_path mozilla.
func (d *Daemon) settleRace(gen, change uint64, unproven time.Time, wait, poll time.Duration, carries func(*warp.Engine) bool) {
	defer func() {
		if warpRaceGen.Load() == gen {
			warpRacing.Store(false)
		}
	}()
	deadline := time.Now().Add(wait)
	over := func() bool {
		return warpRaceGen.Load() != gen || d.networkChanges.Load() != change || warpActive.Load() ||
			!warpAlways(d.config().Network) || warp.Via.Address() == ""
	}
	for {
		if over() {
			return
		}
		switch {
		case warp.Via.Ready():
			logx.Info("WARP race: won by WARP through Mozilla")
			warp.Default.Stop()
			d.besideOn(warp.Via)
			return
		case warp.Default.Ready() && time.Since(unproven) > warpProofAgain:
			if !carries(warp.Default) {
				unproven = time.Now()
				break
			}
			if over() { // the proof took seconds
				return
			}
			logx.Info("WARP race: won by WARP directly")
			warp.Via.Stop()
			d.besideOn(warp.Default)
			return
		case time.Now().After(deadline):
			logx.Warn("WARP race: no tunnel either way in %s; WARP through Mozilla searches on", wait)
			warp.Default.Stop()
			return
		}
		select {
		case <-d.stop:
			return
		case <-time.After(poll):
		}
	}
}

// warpRecheckEvery is how often a WARP site's failure through WARP
// directly may prove it again (recheckWarpDirect); warpRecheck.at is
// when it last did.
const warpRecheckEvery = 2 * time.Minute

var warpRecheck struct {
	mu sync.Mutex
	at time.Time
}

// recheckWarpDirect runs after a WARP site's connection failed through WARP
// (proxy.OnWarpRuleFailed). WARP directly proved UDP and TCP once, when it
// won the race; on SIM it can lose TCP later and not get it back, while
// WARP through Mozilla works. So on the race's mode alone (always, path
// auto), at most every warpRecheckEvery, it is proved again, and when it
// fails WARP through Mozilla takes the WARP sites and calls (as
// connectBeside).
func (d *Daemon) recheckWarpDirect() {
	n := d.config().Network
	if !beside() || besideEngine.Load() != warp.Default || !warpAlways(n) || !warpPathAuto(n) || warpOnly(n) {
		return
	}
	warpRecheck.mu.Lock()
	if !warpRecheck.at.IsZero() && time.Since(warpRecheck.at) < warpRecheckEvery {
		warpRecheck.mu.Unlock()
		return
	}
	warpRecheck.at = time.Now()
	warpRecheck.mu.Unlock()
	change := d.networkChanges.Load()
	if warpCarries(warp.Default) {
		return
	}
	if d.networkChanges.Load() != change || !beside() || besideEngine.Load() != warp.Default {
		return // the proof took seconds; something else took over
	}
	logx.Warn("WARP directly no longer carries the WARP sites; WARP through Mozilla takes them and the calls")
	warpBeside.Store(false) // besideOn(warp.Via) routes them again once it has a tunnel
	if err := configureAPIRelay(d.config().Network); err != nil {
		logx.Warn("WARP: going back to Mozilla for the WARP sites failed err=%s", logx.Err(err))
	}
	d.startBeside(false)
}

// warpProofWait is how long WARP directly has to carry one request before
// it wins a race; warpProofAgain, how soon a tunnel that carried nothing is
// tried again. Tests change warpProofWait.
var warpProofWait = 6 * time.Second

const warpProofAgain = 5 * time.Second

// warpCarries reports whether UDP, the calls' way, and TCP, the WARP
// sites', went through e's tunnel: on SIM, WARP directly can get a tunnel
// (ready) that then carries nothing, or UDP but no TCP, and the calls and
// sites must not go to it. Tests change it.
var warpCarries = func(e *warp.Engine) bool { return carriesBoth(e.Address()) }

func carriesBoth(socks string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), warpProofWait)
	defer cancel()
	// Both at once, each with all of warpProofWait: UDP lost twice on SIM
	// left TCP under a second.
	udp := make(chan error, 1)
	go func() { udp <- udpAnswered(ctx, socks) }()
	conn, err := socksDial(socks)(ctx, "tcp", warpProofTCP)
	if err != nil {
		cancel()
		<-udp
		logx.Warn("WARP race: WARP directly has a tunnel but carried no TCP err=%s", logx.Err(err))
		return false
	}
	conn.Close()
	if err := <-udp; err != nil {
		logx.Warn("WARP race: WARP directly carried TCP but no UDP err=%s", logx.Err(err))
		return false
	}
	return true
}

// warpProofTCP is where carriesBoth's TCP connection goes.
const warpProofTCP = "1.1.1.1:443"

// warpProbeQuery is a DNS query (cloudflare.com, A) for warpProbeDNS.
var warpProbeQuery = []byte{0x7a, 0x31, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
	10, 'c', 'l', 'o', 'u', 'd', 'f', 'l', 'a', 'r', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}

const warpProbeDNS = "1.1.1.1:53"

// udpAnswered sends warpProbeQuery to warpProbeDNS through the SOCKS5 port
// socks (UDP ASSOCIATE, as a call's packets go), again every 2 s as UDP may
// be lost, and returns nil at the first answer, or why there was none
// before ctx ended.
func udpAnswered(ctx context.Context, socks string) error {
	a, err := tun.SOCKS5Associate(ctx, socks, "", "")
	if err != nil {
		return err
	}
	defer a.Close()
	stop := context.AfterFunc(ctx, a.Close) // ends Recv
	defer stop()
	go func() {
		for ctx.Err() == nil && a.Send(warpProbeDNS, warpProbeQuery) == nil {
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
		}
	}()
	if _, _, err := a.Recv(make([]byte, 512)); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("no answer in time: %w", ctx.Err())
		}
		return err
	}
	return nil
}

// mozillaSOCKS is a local SOCKS5 proxy whose every connection goes to
// Mozilla's current session, never routed: the routing rules would send
// WARP's own gateway connections back into WARP.
type mozillaSOCKS struct {
	once sync.Once
	addr string
	err  error
}

func (d *Daemon) mozillaProxy() (string, error) {
	m := &d.mozillaSOCKS
	m.once.Do(func() {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			m.err = err
			return
		}
		s := proxy.NewSOCKSServer(mozillaOnly{d}, config.HandshakeTimeout, config.IdleTimeout, 64)
		s.AllowUDP = func(string, string) bool { return false } // WARP's h2 tunnel is TCP
		go proxy.ServeSOCKS(ln, s)
		go func() { <-d.stop; _ = ln.Close() }()
		m.addr = ln.Addr().String()
	})
	return m.addr, m.err
}

// mozillaOnly opens tunnels on the engine's current Mozilla session, and
// none while Mozilla goes through WARP (the loop WARP → Mozilla → WARP).
type mozillaOnly struct{ d *Daemon }

func (m mozillaOnly) OpenTunnel(authority string) (net.Conn, error) {
	// The engine's scan also tries WARP's gateways on 500, 1701, 4500, 4443
	// and 8095, which Mozilla refuses: refused here, without the round trip.
	if _, port, err := net.SplitHostPort(authority); err != nil || !proxy.PortAllowed(port) {
		return nil, errViaPort
	}
	e := m.d.currentEngine()
	if e == nil || warpActive.Load() {
		return nil, errProxyNotRunning
	}
	c := e.reserve()
	if c == nil {
		return nil, errProxyNotRunning
	}
	release := e.releaseFunc()
	conn, err := c.OpenTunnel(authority)
	if err != nil {
		release()
		// The next phone log says whether Mozilla reaches WARP's gateways
		// (a 502 "Destination IP Prohibited" says Fastly refuses them).
		logx.Info("WARP through Mozilla: Mozilla did not open gateway=%s err=%s", authority, logx.Err(err))
		return nil, err
	}
	logx.Info("WARP through Mozilla: Mozilla opened gateway=%s", authority)
	return releasingConn(conn, release), nil
}

// errViaPort is a gateway port Mozilla's proxy does not connect to.
var errViaPort = errors.New("Mozilla's proxy does not connect to this port")

// viaMozillaHere reports whether WARP got through only inside Mozilla on
// this network before.
func (d *Daemon) viaMozillaHere(ctx context.Context) bool {
	return evasion.NetworkMemory().Start(warpDir(), d.operator(ctx).key) == evasion.ViaMozilla
}

// connectBeside connects to Mozilla directly and starts WARP through it.
// A failure leaves the engine as it was, for the caller to wait on.
func (d *Daemon) connectBeside(ctx context.Context, connect func(context.Context) (*proxy.Controller, error)) (*proxy.Controller, error) {
	warpActive.Store(false)
	// An older run through Mozilla goes, flag and all: else warpReady of the
	// new run would find the flag set and not route through it. A search
	// the direct way goes on until Mozilla connects (startBeside ends it).
	warpBeside.Store(false)
	warp.Via.Stop()
	if err := configureAPIRelay(d.config().Network); err != nil {
		return nil, err
	}
	logx.Info("WARP: its gateways do not answer here; Mozilla directly, and WARP through Mozilla for calls")
	controller, err := connect(proxy.OneGuardianRound(ctx))
	if err != nil {
		logx.Info("WARP through Mozilla: Mozilla did not connect directly err=%s", logx.Err(err))
		return nil, err
	}
	d.startBeside(false)
	return controller, nil
}

// startBeside starts the engine through Mozilla (warp.Via); warpReady turns
// it on once it has a tunnel. The search the direct way ends, unless racing
// keeps it on.
func (d *Daemon) startBeside(racing bool) {
	if !racing {
		warp.Default.Stop()
	}
	addr, err := d.mozillaProxy()
	if err == nil {
		_, err = warp.Via.StartVia(warpDir(), addr)
	}
	if err != nil {
		logx.Warn("WARP through Mozilla: failed to start err=%s", logx.Err(err))
	}
}

// endBeside stops WARP through Mozilla: another network, the proxy off, or
// the mode changed. Also a run still without a tunnel (warpBeside unset).
func endBeside(n config.Network) {
	warpRaceGen.Add(1) // a race going on ends
	warpRacing.Store(false)
	on := warpBeside.Swap(false)
	warp.Via.Stop()
	if !on {
		return
	}
	if err := configureAPIRelay(n); err != nil {
		logx.Warn("WARP: going back to direct connections failed err=%s", logx.Err(err))
	}
	logx.Info("WARP through Mozilla stopped")
}
