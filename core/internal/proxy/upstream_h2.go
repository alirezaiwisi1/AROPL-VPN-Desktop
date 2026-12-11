package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"github.com/armanlife/arman-vpn-client/core/internal/controlplane"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
)

// The keepalive checks this often, PINGing only when no data has arrived since
// its last check, and waits this long for an answer. After a PING goes
// unanswered the next one is sent after upstreamKeepAliveRetry, not a full
// interval later. Tests shorten these values.
var (
	upstreamKeepAliveInterval    = 5 * time.Second
	upstreamKeepAlivePingTimeout = 4 * time.Second
	upstreamKeepAliveRetry       = 1 * time.Second
	// upstreamKeepAliveIdleInterval replaces the interval while no stream is
	// open, so an idle phone's radio can rest; mobile NATs keep ≥30 s.
	upstreamKeepAliveIdleInterval = 25 * time.Second
)

const (
	// upstreamKeepAliveMisses is how many PINGs in a row must go
	// unanswered before the session counts as dead. A PING that waits
	// behind a video's data on a busy phone link is no miss: data arriving
	// meanwhile shows the connection alive (watchedConn).
	upstreamKeepAliveMisses = 2
	// An upload fills the link's queue, and the answer to a PING behind it
	// may take many seconds while nothing arrives. upstreamBusyWrite is how
	// much must have left since data last arrived to think so, and
	// upstreamBusyGrace how long that may go on, for a connection that died
	// during an upload.
	upstreamBusyWrite = 256 << 10
	upstreamBusyGrace = 45 * time.Second
	// upstreamStreamWindow is how much a server may send on one tunnel ahead of
	// what arrived here. Every tunnel shares one connection, so the answer to a
	// new one comes behind all of it: the default 4 MiB makes a new connection
	// wait seconds beside a download (SESSIONS.md). One tunnel's speed is at most
	// this per round trip. Several tunnels add up: the connection's window stays
	// large, since a client that stopped reading holds on to its share of it.
	upstreamStreamWindow = 1 << 20
)

// upstreamPathDown reports that the way every session takes is down for
// now (WARP looking for its tunnel again): an unanswered PING then is the
// way's, and counts against no session. The service sets it.
var upstreamPathDown atomic.Pointer[func() bool]

// SetUpstreamPathDown sets upstreamPathDown.
func SetUpstreamPathDown(down func() bool) { upstreamPathDown.Store(&down) }

func pathDown() bool {
	down := upstreamPathDown.Load()
	return down != nil && (*down)()
}

var errProxyHTTP2Unavailable = errors.New("proxy did not negotiate HTTP/2")

type h2ProxySession struct {
	raw       net.Conn
	cc        *http2.ClientConn
	watched   *watchedConn
	opened    time.Time
	proxyHost string
	token     string
	timeout   time.Duration
	tokenMu   sync.RWMutex
	health    sessionFailureTracker
	closeOnce sync.Once
	closeErr  error

	// alive is cleared once a keepalive PING fails or the session is closed,
	// so the pool can skip it before binding a client connection to it.
	alive atomic.Bool
	// goAwayErr is set by a GOAWAY with an error code: not a graceful drain.
	goAwayErr atomic.Bool
	// goneAway is set once an open is refused after the server's GOAWAY;
	// Go 1.27's HTTP/2 client does not show a GOAWAY in its State.
	goneAway atomic.Bool
	// stopKeepAlive stops the keepalive goroutine on Close.
	stopKeepAlive context.CancelFunc
}

func newH2ProxySession(proxyURL *url.URL, token string, timeout time.Duration) (*h2ProxySession, error) {
	session, err := dialH2ProxySession(proxyURL, token, timeout)
	if err != nil {
		return nil, err
	}
	logx.Debug("upstream HTTP/2 session established proxy=%s", session.proxyHost)
	return session, nil
}

// dialH2ProxySession establishes an HTTP/2 session without logging it; the
// latency measurement opens one per location.
func dialH2ProxySession(proxyURL *url.URL, token string, timeout time.Duration) (*h2ProxySession, error) {
	return dialH2ProxySessionContext(context.Background(), proxyURL, token, timeout)
}

func dialH2ProxySessionContext(ctx context.Context, proxyURL *url.URL, token string, timeout time.Duration) (*h2ProxySession, error) {
	proxyHost := proxyURL.Host
	if proxyURL.Port() == "" {
		proxyHost = proxyURL.Hostname() + ":443"
	}

	// The timeout covers resolving, connecting, and the TLS handshake, as
	// tls.DialWithDialer did.
	dialCtx, cancelDial := ctx, context.CancelFunc(func() {})
	if timeout > 0 {
		dialCtx, cancelDial = context.WithTimeout(ctx, timeout)
	}
	defer cancelDial()
	proxyTLS, raw, err := dialUpstreamTLS(dialCtx, proxyURL, proxyHost)
	if err != nil {
		return nil, err
	}
	if err := dialCtx.Err(); err != nil {
		_ = proxyTLS.Close()
		return nil, err
	}

	transport, err := newUpstreamH2Transport()
	if err != nil {
		_ = proxyTLS.Close()
		return nil, err
	}
	session := &h2ProxySession{
		raw:       proxyTLS,
		watched:   raw,
		opened:    time.Now(),
		proxyHost: proxyHost,
		token:     token,
		timeout:   timeout,
	}
	// x/net calls this only for a GOAWAY whose code is not NO_ERROR.
	transport.CountError = func(name string) {
		if strings.HasPrefix(name, "recv_goaway_") {
			session.goAwayErr.Store(true)
		}
	}
	cc, err := transport.NewClientConn(proxyTLS)
	if err != nil {
		_ = proxyTLS.Close()
		return nil, err
	}
	session.cc = cc

	ctx, cancel := context.WithCancel(context.Background())
	session.stopKeepAlive = cancel
	session.alive.Store(true)
	go session.runKeepAlive(ctx)

	return session, nil
}

// newUpstreamH2Transport is the HTTP/2 client of a session to Mozilla.
func newUpstreamH2Transport() (*http2.Transport, error) {
	transport, err := http2.ConfigureTransports(&http.Transport{
		HTTP2: &http.HTTP2Config{MaxReceiveBufferPerStream: upstreamStreamWindow},
	})
	if err != nil {
		return nil, err
	}
	// A new tunnel waits for a free stream when the server's
	// MAX_CONCURRENT_STREAMS is reached, rather than failing as if the
	// connection were gone.
	transport.StrictMaxConcurrentStreams = true
	transport.ReadIdleTimeout = 30 * time.Second
	transport.PingTimeout = 15 * time.Second
	transport.WriteByteTimeout = 30 * time.Second
	return transport, nil
}

// upstreamH2KeepAliveDelay returns the remaining quiet time before a PING.
func upstreamH2KeepAliveDelay(watched *watchedConn, since, now time.Time) time.Duration {
	lastRead := watched.lastRead.Load()
	if lastRead >= since.UnixNano() {
		if delay := time.Unix(0, lastRead).Add(upstreamKeepAliveInterval).Sub(now); delay > 0 {
			return delay
		}
	}
	return 0
}

// runKeepAlive pings the upstream connection when no recent inbound data
// already shows it is alive, so a silently dropped idle session is noticed
// before a client next tries to open a tunnel through it.
func (s *h2ProxySession) runKeepAlive(ctx context.Context) {
	// A timer, not a ticker: after an unanswered PING it is reset to the
	// short retry so the next PING comes at once, and back to the full
	// interval once one is answered. This finds a dead connection faster
	// without PINGing a healthy one any more often.
	lastCheck := time.Now()
	timer := time.NewTimer(upstreamKeepAliveInterval)
	defer timer.Stop()

	misses := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			now := time.Now()
			if delay := upstreamH2KeepAliveDelay(s.watched, lastCheck, now); delay > 0 {
				lastCheck = now
				timer.Reset(delay)
				continue
			}
			sent := time.Now()
			pingCtx, cancel := context.WithTimeout(ctx, upstreamKeepAlivePingTimeout)
			err := s.cc.Ping(pingCtx)
			cancel()
			lastCheck = time.Now()
			if err == nil {
				misses = 0
				if s.cc.State().StreamsActive == 0 {
					timer.Reset(upstreamKeepAliveIdleInterval)
				} else {
					timer.Reset(upstreamKeepAliveInterval)
				}
				continue
			}
			if ctx.Err() != nil {
				return
			}
			closed := s.cc.State().Closed
			if !closed && (s.watched.readSince(sent) || s.watched.uploading() || pathDown()) {
				// Busy, not dead: data came while the PING waited, or it
				// waits behind an upload; or the way itself is down.
				misses = 0
				timer.Reset(upstreamKeepAliveInterval)
				continue
			}
			if misses++; misses < upstreamKeepAliveMisses && !closed {
				logx.Debug("upstream HTTP/2 keepalive PING unanswered proxy=%s misses=%d err=%s", s.proxyHost, misses, logx.Err(err))
				timer.Reset(upstreamKeepAliveRetry)
				continue
			}
			s.alive.Store(false)
			reportConnectionLost(s.proxyHost, s.watched.RemoteAddr(), time.Since(s.opened), s.cc.State().StreamsActive, s.watched.failure(), err)
			// The tunnels waiting on the dead connection fail now and
			// are retried on a new session, instead of waiting out
			// their CONNECT timeout.
			_ = s.cc.Close()
			return
		}
	}
}

// IsAlive reports whether this session can still carry new tunnels. A
// session whose streams are all in use is busy, not dead: new tunnels wait
// for a free stream (StrictMaxConcurrentStreams). A connection closing after
// a GOAWAY may still look alive here; its next open fails and the session is
// rebuilt then.
func (s *h2ProxySession) IsAlive() bool {
	if !s.alive.Load() {
		return false
	}
	st := s.cc.State()
	return !st.Closed && !st.Closing && !s.goneAway.Load()
}

// draining reports a connection the server is closing gracefully (GOAWAY
// NO_ERROR): it takes no new tunnels, but nothing is wrong with the server.
func (s *h2ProxySession) draining() bool {
	st := s.cc.State()
	return s.alive.Load() && (st.Closing || s.goneAway.Load()) && !st.Closed && !s.goAwayErr.Load()
}

// refusedAfterGoAway reports an open the HTTP/2 client refused because the
// server sent GOAWAY. Its errors are unexported, hence the text.
func refusedAfterGoAway(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "client conn not usable") || strings.Contains(msg, "graceful shutdown GOAWAY")
}

// saturated reports whether every stream the server allows is in use or
// waited for, so a new tunnel has to wait for one to end.
func (s *h2ProxySession) saturated() bool {
	st := s.cc.State()
	return st.MaxConcurrentStreams > 0 && st.StreamsActive+st.StreamsReserved+st.StreamsPending >= int(st.MaxConcurrentStreams)
}

// saturatedOpenWait bounds how long a new tunnel waits for a free stream on
// a session whose streams are all in use.
const saturatedOpenWait = 10 * time.Second

// errSessionSaturated is a tunnel that found no free stream in time. The
// session is busy, not broken: it is neither counted against its health nor
// rebuilt (which would fetch a new pass for nothing).
var errSessionSaturated = errors.New("upstream session has no free stream")

func (s *h2ProxySession) OpenTunnel(authority string) (net.Conn, error) {
	conn, err := s.openTunnel(authority)
	if refusedStream(err) {
		// Not processed by the server: safe to send once more (RFC 9113 8.7).
		conn, err = s.openTunnel(authority)
	}
	return conn, err
}

func (s *h2ProxySession) openTunnel(authority string) (net.Conn, error) {
	reqBody := newTunnelWriteBuffer(defaultTunnelWriteBufSize)
	busy := s.saturated()
	timeout := s.timeout
	if busy && (timeout <= 0 || timeout > saturatedOpenWait) {
		timeout = saturatedOpenWait
	}
	resp, cancel, err := roundTripWithOpenTimeout(timeout, func(ctx context.Context) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "http://"+authority, reqBody)
		if err != nil {
			return nil, err
		}
		req.Host = authority
		req.URL.Host = s.proxyHost
		req.Header.Set("Proxy-Authorization", "Bearer "+s.bearerToken())
		// As Firefox's CONNECT; Go would otherwise name itself.
		req.Header.Set("User-Agent", controlplane.FirefoxUserAgent())
		return s.cc.RoundTrip(req)
	})
	if err != nil {
		reqBody.failRead(io.ErrClosedPipe)
		var timeoutErr *tunnelOpenTimeoutError
		// busy was sampled before the request: it may have lost the race
		// for the last free stream since.
		if errors.As(err, &timeoutErr) && (busy || s.saturated()) {
			return nil, fmt.Errorf("%w: %w", errSessionSaturated, err)
		}
		if refusedAfterGoAway(err) {
			s.goneAway.Store(true)
		}
		if s.draining() {
			return nil, fmt.Errorf("%w: %w", errSessionDraining, err)
		}
		return nil, s.health.observe(authority, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		cancel()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		_ = resp.Body.Close()
		reqBody.failRead(io.ErrClosedPipe)
		return nil, s.health.observe(authority, &proxyConnectHTTPError{
			statusCode: resp.StatusCode,
			status:     resp.Status,
			body:       strings.TrimSpace(string(body)),
		})
	}
	s.health.observe(authority, nil)

	return &tunnelConn{
		reader:  resp.Body,
		writer:  reqBody,
		reqBody: reqBody,
		name:    "h2-connect-stream",
		cancel:  cancel,
	}, nil
}

func (s *h2ProxySession) bearerToken() string {
	s.tokenMu.RLock()
	defer s.tokenMu.RUnlock()
	return s.token
}

func (s *h2ProxySession) UpdateToken(token string) error {
	if strings.TrimSpace(token) == "" {
		return fmt.Errorf("empty proxy session token")
	}
	s.tokenMu.Lock()
	s.token = token
	s.tokenMu.Unlock()
	return nil
}

func (s *h2ProxySession) Close() error {
	s.closeOnce.Do(func() {
		s.alive.Store(false)
		if s.stopKeepAlive != nil {
			s.stopKeepAlive()
		}
		if s.cc != nil {
			s.closeErr = s.cc.Close()
		}
		if s.raw != nil {
			if closeErr := s.raw.Close(); s.closeErr == nil {
				s.closeErr = closeErr
			}
		}
	})
	return s.closeErr
}
