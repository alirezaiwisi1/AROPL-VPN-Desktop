package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"

	"github.com/armanlife/arman-vpn-client/core/internal/routing"
)

// fullProxySession is a session whose streams are all in use while full.
type fullProxySession struct {
	fakeProxySession
	full bool
}

func (s *fullProxySession) saturated() bool { return s.full }

func (s *fullProxySession) OpenTunnel(authority string) (net.Conn, error) {
	if s.full {
		s.openCount.Add(1)
		return nil, errSessionSaturated
	}
	return s.fakeProxySession.OpenTunnel(authority)
}

// One client (all of TUN is one) whose slot is full moves on to a slot with
// a free stream; a full slot is neither retired nor closed.
func TestPoolSpillsSaturatedClientToAnotherSlot(t *testing.T) {
	sessions := []*fullProxySession{{full: true}, {full: true}, {full: true}}
	var created int
	pool, err := newProxySessionPool(len(sessions), func() (proxySession, error) {
		created++
		return sessions[created-1], nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	pinned := pool.nextSlot("127.0.0.1")
	free := (pinned + 1) % len(sessions)
	sessions[free].full = false
	for i := 0; i < 3; i++ {
		conn, err := pool.OpenTunnelForClient("example.com:443", "127.0.0.1")
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		_ = conn.Close()
	}
	if got := sessions[free].openCount.Load(); got != 3 {
		t.Fatalf("the free slot took %d tunnels, want 3", got)
	}
	for i, s := range sessions {
		if s.closeCount.Load() != 0 {
			t.Fatalf("slot %d was closed", i)
		}
	}
	// With every slot full the last one is still tried, and its saturation
	// comes back without retiring anything.
	sessions[free].full = true
	if _, err := pool.OpenTunnelForClient("example.com:443", "127.0.0.1"); !errors.Is(err, errSessionSaturated) {
		t.Fatalf("want errSessionSaturated, got %v", err)
	}
}

// A tunnel that loses the race for the last free stream is saturation, not
// an open timeout that counts against the session.
func TestLastStreamRaceIsSaturation(t *testing.T) {
	s := pipeH2Session(t, 400*time.Millisecond, 3)
	for _, target := range []string{"a:443", "b:443"} {
		c, err := s.OpenTunnel(target)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	time.Sleep(50 * time.Millisecond)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, target := range []string{"c:443", "d:443", "e:443", "f:443"} {
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			<-start
			c, err := s.OpenTunnel(target)
			if err == nil {
				// Held until all are done, so the streams stay in use.
				t.Cleanup(func() { _ = c.Close() })
				return
			}
			if !errors.Is(err, errSessionSaturated) {
				t.Errorf("%s: want errSessionSaturated, got %v", target, err)
			}
		}(target)
	}
	close(start)
	wg.Wait()
}

// A server's graceful GOAWAY (NO_ERROR) drains the session: it is rebuilt,
// never blamed on the server.
func TestGracefulGoAwayIsNotAServerFault(t *testing.T) {
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		_, _ = io.Copy(flushWriter{w}, r.Body)
	}))
	site.EnableHTTP2 = true
	site.StartTLS()
	defer site.Close()
	cfg := site.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	cfg.NextProtos = []string{"h2"}
	raw, err := tls.Dial("tcp", site.Listener.Addr().String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := newUpstreamH2Transport()
	if err != nil {
		t.Fatal(err)
	}
	s := &h2ProxySession{raw: raw, proxyHost: site.Listener.Addr().String(), token: "pass", timeout: 2 * time.Second, stopKeepAlive: func() {}}
	transport.CountError = func(name string) {
		if strings.HasPrefix(name, "recv_goaway_") {
			s.goAwayErr.Store(true)
		}
	}
	if s.cc, err = transport.NewClientConn(raw); err != nil {
		t.Fatal(err)
	}
	s.alive.Store(true)
	defer s.Close()
	held, err := s.OpenTunnel("a:443")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = site.Config.Shutdown(ctx) }() // GOAWAY NO_ERROR; waits for held
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err := s.OpenTunnel("b:443")
		if err != nil {
			if !errors.Is(err, errSessionDraining) || serverFault(err) || !shouldRebuildProxySession(err) {
				t.Fatalf("want a rebuilt, blameless errSessionDraining, got %v", err)
			}
			break
		}
		_ = c.Close()
		if time.Now().After(deadline) {
			t.Fatal("opens never stop after GOAWAY")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s.IsAlive() {
		t.Fatal("a drained session takes no new tunnels")
	}
	s.goAwayErr.Store(true)
	if s.draining() {
		t.Fatal("a GOAWAY with an error code is no graceful drain")
	}
}

func TestRefusedStreamDoesNotRebuild(t *testing.T) {
	err := http2.StreamError{StreamID: 3, Code: http2.ErrCodeRefusedStream}
	if !refusedStream(err) || shouldRebuildProxySession(err) {
		t.Fatal("REFUSED_STREAM must be retried, not rebuilt")
	}
	if refusedStream(http2.StreamError{Code: http2.ErrCodeCancel}) {
		t.Fatal("only REFUSED_STREAM is safe to retry")
	}
}

// A stream queued just before a GOAWAY fails at once instead of waiting
// out the open timeout.
func TestHeadersOnADrainingConnectionFailFast(t *testing.T) {
	p := newFakeUDPProxy(t)
	c := p.dial(t)
	s := &udpH2Stream{c: c, opened: make(chan error, 1), in: make(chan []byte, 1), done: make(chan struct{})}
	c.mu.Lock()
	c.pendingOpens++
	c.draining = true
	c.mu.Unlock()
	if err := c.writeHeaders(s, "t", "a.example", "443"); err != nil {
		t.Fatal(err)
	}
	if err := <-s.opened; !errors.Is(err, errUDPConnClosed) {
		t.Fatalf("want errUDPConnClosed, got %v", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pendingOpens != 0 || len(c.streams) != 0 {
		t.Fatalf("pending %d, streams %d", c.pendingOpens, len(c.streams))
	}
}

// A server that accepts a plain http:// request and never answers lets go
// of the client after httpForwardIdle.
func TestHTTPProxyPlainRequestIdleEnds(t *testing.T) {
	old := httpForwardIdle.Load()
	httpForwardIdle.Store(int64(200 * time.Millisecond))
	t.Cleanup(func() { httpForwardIdle.Store(old) })
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() {
		for {
			conn, err := silent.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, conn) }()
		}
	}()
	proxyAddr := startMixedProxy(t, &SOCKSServer{upstream: backendOpener(silent.Addr().String())})
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "GET http://silent.example/ HTTP/1.1\r\nHost: silent.example\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, _ = io.ReadAll(conn)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("the client waited %s", d)
	}
}

func ednsQuery(t *testing.T, edns uint16) []byte {
	t.Helper()
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("big.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	if edns > 0 {
		var opt dnsmessage.ResourceHeader
		if err := opt.SetEDNS0(int(edns), dnsmessage.RCodeSuccess, false); err != nil {
			t.Fatal(err)
		}
		msg.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
	}
	out, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// An answer bigger than the client takes over UDP comes back as header and
// question with TC set, so the client asks again over TCP.
func TestDNSOverUDPTruncatesBigAnswers(t *testing.T) {
	bigAnswer := func(_ context.Context, query []byte) ([]byte, error) {
		var p dnsmessage.Parser
		h, err := p.Start(query)
		if err != nil {
			return nil, err
		}
		qs, _ := p.AllQuestions()
		msg := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true}, Questions: qs}
		for i := range 100 {
			msg.Answers = append(msg.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: qs[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
				Body:   &dnsmessage.AResource{A: netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}).As4()},
			})
		}
		return msg.Pack()
	}
	for _, tc := range []struct {
		edns  uint16
		room  int
		trunc bool
	}{{0, 9000, true}, {4096, 9000, false}, {4096, 1000, true}} {
		tun := newDNSUDPTunnel(bigAnswer)
		if err := tun.WritePacket(ednsQuery(t, tc.edns)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, tc.room)
		n, err := tun.ReadPacket(buf)
		_ = tun.Close()
		if err != nil {
			t.Fatal(err)
		}
		var msg dnsmessage.Message
		if err := msg.Unpack(buf[:n]); err != nil {
			t.Fatalf("edns %d room %d: %v", tc.edns, tc.room, err)
		}
		if msg.Truncated != tc.trunc || (tc.trunc && (len(msg.Answers) != 0 || len(msg.Questions) != 1 || msg.ID != 7)) {
			t.Fatalf("edns %d room %d: TC=%v answers=%d questions=%d", tc.edns, tc.room, msg.Truncated, len(msg.Answers), len(msg.Questions))
		}
	}
}

// A direct dial that fails is not counted as a direct connection.
func TestFailedDirectDialIsNotCounted(t *testing.T) {
	routed := NewRoutedOpener(&countingOpener{})
	routed.dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("refused") }
	router, err := routing.New(routing.Config{Direct: []string{"domain:shop.ir"}})
	if err != nil {
		t.Fatal(err)
	}
	routed.SetRouter(router)
	if _, err := routed.OpenTunnel("www.shop.ir:443"); err == nil {
		t.Fatal("want the dial's error")
	}
	if _, err := routed.OpenUDP("www.shop.ir:443", ""); err == nil {
		t.Fatal("want the dial's error")
	}
	if c := routed.Counts(); c.Direct != 0 {
		t.Fatalf("counts %+v", c)
	}
}
