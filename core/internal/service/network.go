package service

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/controlplane"
	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
	"github.com/armanlife/arman-vpn-client/core/internal/guardian"
	"github.com/armanlife/arman-vpn-client/core/internal/hellosplit"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/resolver"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

const apiRelayDialTimeout = 20 * time.Second

// resolverDialer dials through the configured DNS servers with a timeout.
type resolverDialer struct{ timeout time.Duration }

func (d resolverDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	conn, err := resolver.Dial(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return hellosplit.Wrap(conn), nil
}

func (d resolverDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

// configureDNS installs the configured DNS servers for every connection
// this program opens itself.
func configureDNS(cfg config.DNS) error {
	r, err := resolver.New(cfg.Servers, cfg.FallbackToSystem)
	if err != nil {
		return err
	}
	if r.System() {
		resolver.Set(nil)
		logx.Info("DNS: system resolver")
		return nil
	}
	resolver.Set(r)
	logx.Info("DNS: servers=%s", r)
	return nil
}

// configureAPIRelay sends the control-plane requests through the user's
// relay at n.APIRelay when they cannot go directly (relayFallback). Shared
// Guardian recovery has its own switch. Only the Firefox Accounts, Guardian,
// server-list, geo-file, and flag requests are affected; the VPN traffic
// keeps talking to Mozilla's proxy directly. n.APIRelayECH hides the
// relay's name with Encrypted Client Hello (echDialer).
// lastWarpOnly and lastWarpAlways are network.warp_only and
// network.warp_always as configureAPIRelay last applied them.
var lastWarpOnly, lastWarpAlways atomic.Bool

// apiRelayMu makes each configureAPIRelay whole: the WARP timer and a saved
// setting call it from different goroutines, and the globals it sets must
// come from one call.
var apiRelayMu sync.Mutex

func configureAPIRelay(n config.Network) error {
	apiRelayMu.Lock()
	defer apiRelayMu.Unlock()
	hellosplit.Set(n.HelloSplit)
	if err := proxy.SetEdge(n.Edge); err != nil {
		return fmt.Errorf("network.edge: %w", err)
	}
	if lastWarpOnly.Swap(warpOnly(n)) != warpOnly(n) {
		// In or out of WARP alone: the next connection decides again.
		warpActive.Store(false)
	}
	if lastWarpAlways.Swap(warpAlways(n)) != warpAlways(n) {
		// In or out of "always through WARP": back on Automatic, the next
		// connection tries directly first again, instead of staying on the
		// WARP the other mode used. The engine keeps running, and is used
		// at once when the direct connection does not get through.
		warpActive.Store(false)
	}
	if gool, sni := warp.SetGool(n.WarpGool), evasion.SetCustomSNI(n.WarpSNI); gool || sni {
		// A running engine keeps its arguments and ways: the next
		// connection starts it again with gool or without, and with the
		// user's server name or without.
		warpActive.Store(false)
		warp.Default.Stop()
	}
	if !warpWanted(n) && !warpOnly(n) {
		// Turned off, or an upstream proxy took its place.
		warpActive.Store(false)
		warp.Default.Stop()
	}
	if !warpAlways(n) {
		// WARP through Mozilla is "always"'s alone, with a tunnel or still
		// searching for one.
		warpBeside.Store(false)
		warp.Via.Stop()
	}
	proxyKind, proxyAddress, username, password, viaWarp := warpRoute(n)
	if !viaWarp {
		// Mozilla's data past WARP only: never past the user's own proxy.
		proxy.SetDirectData(false)
	}
	if err := resolver.SetUpstreamProxy(proxyKind, proxyAddress, username, password); err != nil {
		return err
	}
	// The sites the routing rules send through WARP alone (routing.warp),
	// and UDP: to the ports Mozilla does not carry (calls), or all of it
	// when WARP alone is used.
	if viaWarp {
		// No readiness: Mozilla goes through WARP too, so a WARP site waits
		// for WARP's tunnel (warpDialer) rather than going to Mozilla at once.
		proxy.SetWarpDial(warpDialer(warp.Default, proxyAddress), nil)
		proxy.SetWarpUDP(warpUDPOpener(warp.Default, proxyAddress), warpOnly(n))
	} else if beside() {
		// Mozilla directly; only those through the engine beside it: WARP
		// through Mozilla, or WARP directly when it won the race (the loser,
		// warp.Via then, is stopped and has no port).
		e := besideEngine.Load()
		addr := e.Address()
		proxy.SetWarpDial(warpDialer(e, addr), e.Ready)
		proxy.SetWarpUDP(warpUDPOpener(e, addr), false)
		logx.Info("WARP beside Mozilla carries the WARP sites and the UDP Mozilla does not (calls) way=%s socks=%s", e.Way(), addr)
	} else {
		proxy.SetWarpDial(nil, nil)
		proxy.SetWarpUDP(nil, false)
	}
	switch {
	case viaWarp:
		logx.Info("connections to Mozilla and the control plane go through WARP socks=%s", proxyAddress)
	case proxyAddress != "":
		logx.Info("connections to Mozilla and the control plane go through the upstream proxy=%s kind=%s", proxyAddress, proxyKind)
	}
	raw := strings.TrimSpace(n.APIRelayInUse())
	if raw != "" {
		if err := config.ValidateRelay(raw); err != nil {
			return err
		}
	}
	// An enabled personal relay takes precedence. Turning it off must not
	// disable the independently configured shared Guardian-only fallback.
	guardian.SetRegionRecovery(nil)
	// A build that cannot authorize a pooled request must not even fetch the
	// node list: it would never be served. Only an official build can, so a
	// copy assembled from this repository alone simply goes without.
	if n.SharedRelayInUse() && evasion.Authorize(http.MethodGet, "health") != nil &&
		(controlplane.UsesDefaultTransport() || controlplane.Transport() == apiRelayTransport) {
		pool := newAutomaticRelays(n)
		guardian.SetRegionRecovery(func(req *http.Request) (*http.Response, error) {
			// A custom route may be installed after daemon configuration.
			// Its responses must never escape through an automatic relay.
			if !controlplane.UsesDefaultTransport() {
				return nil, nil
			}
			return pool.recover(req)
		})
	}
	if raw == "" {
		// Only a relay this function set is taken away: another transport
		// (a test's fixture) stays, so starting a daemon never sends a
		// test's requests to the real services.
		if apiRelayTransport != nil && controlplane.Transport() == apiRelayTransport {
			controlplane.SetTransport(nil)
		}
		apiRelayTransport = nil
		return nil
	}
	relay, _ := url.Parse(raw)
	dialer := resolverDialer{timeout: apiRelayDialTimeout}
	base := &http.Transport{
		DialContext:     dialer.DialContext,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	ech := "off"
	if n.APIRelayECH != config.RelayECHOff {
		d, err := newECHDialer(relay.Hostname(), n, dialer.DialContext)
		if err != nil {
			return err
		}
		base.DialTLSContext = d.DialTLSContext
		if !d.require {
			base.DialTLSContext = boundedRelayTLS(d, relayTLSAttemptWait/2)
		}
		ech = config.RelayECHOn
		if d.require {
			ech = config.RelayECHRequire
		}
	}
	transport := &relayFallback{
		direct: controlplane.QuickTransport(directWait),
		relay:  &relayTransport{relay: relay, base: newRelayTLSFallback(base, n, relay.Hostname(), dialer.DialContext, nil)},
	}
	controlplane.SetTransport(transport)
	apiRelayTransport = transport
	logx.Info("control plane API requests sent directly, and through relay=%s ech=%s when that fails", relay.Host, ech)
	return nil
}

const (
	// directWait is how long a request tries to reach Mozilla directly
	// (the connection and TLS each, once the name is known) before it goes
	// through the relay.
	directWait = 4 * time.Second
	// relayFirstFor is how long, after a request had to go through the
	// relay, the next ones go there first, without trying directly.
	relayFirstFor = 10 * time.Minute
)

// relayFallback sends each control-plane request directly, and through the
// user's relay when that cannot work: no connection to the server within
// directWait (nothing was sent, so nothing is sent twice), or Mozilla
// refusing the region (HTTP 451). After such a request the next ones go
// through the relay first for relayFirstFor, or until the network changes,
// so only the first waits; then directly again. A relay that cannot be
// reached falls back to the direct way the same way. So a relay set by
// mistake costs nothing where Mozilla answers.
type relayFallback struct {
	direct http.RoundTripper
	relay  *relayTransport

	mu         sync.Mutex
	relayUntil time.Time
	network    string
}

// AllowsRenewalTunnel keeps the configured API relay available as a fallback.
func (*relayFallback) AllowsRenewalTunnel() bool { return true }

func (t *relayFallback) RoundTrip(req *http.Request) (*http.Response, error) {
	if guardian.UsesTokenRoutes(req) {
		return guardian.DoTokenRoutes(req, t.tryGuardianRelay)
	}
	first, second := http.RoundTripper(t.direct), http.RoundTripper(t.relay)
	if t.relayFirst() {
		first, second = second, first
	}
	resp, why, err := t.try(first, req)
	if why == "" {
		return resp, err
	}
	if first == t.direct {
		t.useRelay(why)
	}
	retry, _, retryErr := t.try(second, req)
	if first == t.relay && retryErr == nil {
		// The relay failed, Mozilla answered: directly from now on.
		t.mu.Lock()
		t.relayUntil = time.Time{}
		t.mu.Unlock()
	}
	if retryErr != nil && err != nil {
		return nil, fmt.Errorf("%w; %s: %w", err, t.relay.relay.Host, retryErr)
	}
	return retry, retryErr
}

func (t *relayFallback) tryGuardianRelay(req *http.Request) (*http.Response, error) {
	resp, _, err := t.try(t.relay, req)
	return resp, err
}

// try sends req through rt. why is set when another way may be tried: the
// server could not be reached (no connection: nothing was sent), or the
// answer is HTTP 451 (closed).
func (t *relayFallback) try(rt http.RoundTripper, req *http.Request) (*http.Response, string, error) {
	out := req.Clone(req.Context())
	if req.Body != nil && req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, "", err
		}
		out.Body = body
	}
	var connected atomic.Bool
	out = out.WithContext(httptrace.WithClientTrace(out.Context(), &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	}))
	resp, err := rt.RoundTrip(out)
	retryable := req.Body == nil || req.GetBody != nil
	switch {
	case err != nil && !connected.Load() && req.Context().Err() == nil && retryable:
		return nil, logx.Err(err), err
	case err == nil && resp.StatusCode == http.StatusUnavailableForLegalReasons && retryable:
		resp.Body.Close()
		return nil, "HTTP 451", fmt.Errorf("%s: HTTP 451", req.URL.Host)
	}
	if resp != nil {
		resp.Request = req
	}
	return resp, "", err
}

// relayFirst reports whether requests go through the relay first now.
func (t *relayFallback) relayFirst() bool {
	network, _ := networkNow()
	t.mu.Lock()
	defer t.mu.Unlock()
	if network != t.network || time.Now().After(t.relayUntil) {
		if !t.relayUntil.IsZero() {
			logx.Info("control plane: trying Mozilla directly again")
		}
		t.relayUntil = time.Time{}
		return false
	}
	return true
}

func (t *relayFallback) useRelay(why string) {
	network, _ := networkNow()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.relayUntil.IsZero() {
		logx.Warn("control plane: Mozilla not reached directly, through relay=%s for %s err=%s", t.relay.relay.Host, relayFirstFor, why)
	}
	t.relayUntil, t.network = time.Now().Add(relayFirstFor), network
}

// apiRelayTransport is the transport configureAPIRelay installed; nil when
// no relay is set.
var apiRelayTransport http.RoundTripper

// relayTransport sends each request to the relay, with the target URL in
// the relay's url parameter (next to its own parameters, such as its secret),
// and the method, headers, and body as they are; the relay forwards it and
// answers with the target's response. The response keeps the original
// request, so cookies and redirects resolve against the target. A relay
// that refuses (docs/relay sets X-Relay-Error) is an error that names
// the relay.
type relayTransport struct {
	relay *url.URL
	base  http.RoundTripper
}

func (t *relayTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	target := *t.relay
	query := target.Query()
	query.Set("url", req.URL.String())
	target.RawQuery = query.Encode()
	out := req.Clone(req.Context())
	out.URL = &target
	out.Host = ""
	resp, err := t.base.RoundTrip(out)
	if err != nil {
		return nil, fmt.Errorf("API relay %s: %w", t.relay.Host, err)
	}
	if reason := resp.Header.Get("X-Relay-Error"); reason != "" {
		resp.Body.Close()
		return nil, fmt.Errorf("API relay %s refused %s: %s", t.relay.Host, req.URL.Host, reason)
	}
	resp.Request = req
	return resp, nil
}
