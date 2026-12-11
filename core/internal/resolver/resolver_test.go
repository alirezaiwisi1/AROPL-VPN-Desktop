package resolver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// answerFor builds a reply to query with the given IPv4 address.
func answerFor(t *testing.T, query []byte, ip [4]byte, ttl uint32) []byte {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil {
		t.Errorf("bad query: %v", err)
		return nil
	}
	reply := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: msg.Header.ID, Response: true, RecursionAvailable: true},
		Questions: msg.Questions,
	}
	q := msg.Questions[0]
	if q.Type == dnsmessage.TypeA {
		reply.Answers = append(reply.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl},
			Body:   &dnsmessage.AResource{A: ip},
		})
	}
	packed, err := reply.Pack()
	if err != nil {
		t.Errorf("packing reply: %v", err)
	}
	return packed
}

func startDoH(t *testing.T, ip [4]byte, hits *atomic.Int32) string {
	return startDoHWithTTL(t, ip, 120, hits)
}

func startDoHWithTTL(t *testing.T, ip [4]byte, ttl uint32, hits *atomic.Int32) string {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != dohContentType || r.URL.Path != "/dns-query" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", dohContentType)
		_, _ = w.Write(answerFor(t, body, ip, ttl))
	}))
	t.Cleanup(srv.Close)
	old := newDoHClient
	newDoHClient = srv.Client
	t.Cleanup(func() { newDoHClient = old })
	return srv.URL + "/dns-query"
}

func startUDPDNS(t *testing.T, ip [4]byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(answerFor(t, buf[:n], ip, 60), addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestParseServerSpecs(t *testing.T) {
	for spec, want := range map[string]string{
		"https://1.1.1.1/dns-query": "https://1.1.1.1/dns-query",
		"https://dns.google":        "https://dns.google/dns-query",
		"tls://1.1.1.1":             "tls://1.1.1.1:853",
		"tls://[2606:4700::1111]":   "tls://[2606:4700::1111]:853",
		"udp://9.9.9.9":             "9.9.9.9",
		"8.8.8.8":                   "8.8.8.8",
		"8.8.8.8:5353":              "udp://8.8.8.8:5353",
		"tcp://1.1.1.1":             "tcp://1.1.1.1:53",
	} {
		s, err := parseServer(spec)
		if err != nil {
			t.Errorf("parseServer(%q): %v", spec, err)
			continue
		}
		if s.String() != want {
			t.Errorf("parseServer(%q) = %s, want %s", spec, s, want)
		}
	}
	for _, bad := range []string{"dns.google", "quic://1.1.1.1", "udp://dns.google", "https://", "1.1.1.1:x:y"} {
		if _, err := parseServer(bad); err == nil {
			t.Errorf("parseServer(%q) should fail", bad)
		}
	}
	if err := Validate([]string{"", " 1.1.1.1 "}); err != nil {
		t.Errorf("blank entries must be ignored: %v", err)
	}
}

func TestDoHLookupAndCache(t *testing.T) {
	var hits atomic.Int32
	url := startDoH(t, [4]byte{23, 235, 42, 1}, &hits)
	r, err := New([]string{url}, false)
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Lookup(context.Background(), "US.m1.fastly-masque.net.")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Addrs) != 1 || res.Addrs[0] != netip.MustParseAddr("23.235.42.1") || res.Source != url || res.Cached {
		t.Fatalf("unexpected result %+v", res)
	}
	res, err = r.Lookup(context.Background(), "us.m1.fastly-masque.net")
	if err != nil || !res.Cached || hits.Load() != 1 {
		t.Fatalf("second lookup should be cached: %+v %v hits=%d", res, err, hits.Load())
	}
}

func TestDoHZeroTTLIsNotCached(t *testing.T) {
	var hits atomic.Int32
	url := startDoHWithTTL(t, [4]byte{23, 235, 42, 1}, 0, &hits)
	r, err := New([]string{url}, false)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		res, err := r.Lookup(context.Background(), "zero-ttl.example")
		if err != nil || res.Cached {
			t.Fatalf("zero-TTL response should not be cached: %+v %v", res, err)
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("zero-TTL lookup hit upstream %d times, want 2", hits.Load())
	}
}

func TestParseAnswerUsesTheShortestCNAMEAndAddressTTL(t *testing.T) {
	for _, tc := range []struct {
		name       string
		cnameTTL   uint32
		addressTTL uint32
		want       time.Duration
	}{
		{name: "alias expires first", cnameTTL: 5, addressTTL: 60, want: 5 * time.Second},
		{name: "zero TTL", cnameTTL: 0, addressTTL: 60, want: noCacheTTL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			qname := dnsmessage.MustNewName("alias.example.")
			target := dnsmessage.MustNewName("target.example.")
			msg := dnsmessage.Message{
				Header:    dnsmessage.Header{Response: true},
				Questions: []dnsmessage.Question{{Name: qname, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
				Answers: []dnsmessage.Resource{
					{Header: dnsmessage.ResourceHeader{Name: qname, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: tc.cnameTTL}, Body: &dnsmessage.CNAMEResource{CNAME: target}},
					{Header: dnsmessage.ResourceHeader{Name: target, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: tc.addressTTL}, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 7}}},
				},
			}
			body, err := msg.Pack()
			if err != nil {
				t.Fatal(err)
			}
			addrs, ttl, err := parseAnswer(body, dnsmessage.TypeA)
			if err != nil || len(addrs) != 1 || ttl != tc.want {
				t.Fatalf("parseAnswer = %v, %v, %v; want one address and TTL %v", addrs, ttl, err, tc.want)
			}
		})
	}
}

func TestCacheExpirationAndConcurrentHits(t *testing.T) {
	srv := &fakeServer{addr: "203.0.113.10", ttl: time.Second}
	r := &Resolver{servers: []server{srv}, cache: make(map[string]cacheEntry)}
	if _, err := r.Lookup(context.Background(), "cache.example"); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	entry := r.cache["cache.example"]
	remaining := time.Until(entry.expires)
	entry.expires = time.Now().Add(-time.Second)
	r.cache["cache.example"] = entry
	r.mu.Unlock()
	if remaining <= 0 || remaining > time.Second {
		t.Fatalf("cached for %s, want no longer than the one-second DNS TTL", remaining)
	}
	if res, err := r.Lookup(context.Background(), "cache.example"); err != nil || res.Cached {
		t.Fatalf("expired entry should trigger a fresh lookup: %+v %v", res, err)
	}

	const callers = 16
	results := make(chan error, callers)
	for range callers {
		go func() {
			res, err := r.Lookup(context.Background(), "cache.example")
			if err == nil && !res.Cached {
				err = errors.New("warm concurrent lookup missed the cache")
			}
			results <- err
		}()
	}
	for range callers {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if srv.hits.Load() != 2 {
		t.Fatalf("upstream received %d lookups; want 2 (one per cache fill)", srv.hits.Load())
	}
}

func TestFailedLookupIsNotCached(t *testing.T) {
	srv := &fakeServer{}
	r := &Resolver{servers: []server{srv}, cache: make(map[string]cacheEntry)}
	if _, err := r.Lookup(context.Background(), "retry.example"); err == nil {
		t.Fatal("expected the first lookup to fail")
	}
	srv.addr = "203.0.113.11"
	res, err := r.Lookup(context.Background(), "retry.example")
	if err != nil || res.Cached || srv.hits.Load() != 2 {
		t.Fatalf("retry after failure: %+v %v, upstream hits=%d", res, err, srv.hits.Load())
	}
}

func TestUDPLookupAndDial(t *testing.T) {
	addr := startUDPDNS(t, [4]byte{127, 0, 0, 1})
	r, err := New([]string{"udp://" + addr}, false)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := r.DialContext(ctx, "tcp", net.JoinHostPort("guardian.example", port))
	if err != nil {
		t.Fatalf("dial through the resolver: %v", err)
	}
	conn.Close()
}

func TestRaceUsesWorkingServerAndReportsFailures(t *testing.T) {
	var hits atomic.Int32
	url := startDoH(t, [4]byte{10, 0, 0, 7}, &hits)
	dead, err := net.ListenPacket("udp", "127.0.0.1:0") // never answers
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	r, _ := New([]string{"udp://" + dead.LocalAddr().String(), url}, false)
	res, err := r.Lookup(context.Background(), "vpn.mozilla.org")
	if err != nil || res.Addrs[0] != netip.MustParseAddr("10.0.0.7") {
		t.Fatalf("race: %+v %v", res, err)
	}

	only, _ := New([]string{"udp://" + dead.LocalAddr().String()}, false)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := only.Lookup(ctx, "vpn.mozilla.org"); err == nil || !strings.Contains(err.Error(), "resolving vpn.mozilla.org failed") {
		t.Fatalf("expected a failure without fallback, got %v", err)
	}
}

func TestSystemAndLiterals(t *testing.T) {
	var r *Resolver
	if !r.System() || r.String() != "system" {
		t.Fatal("nil resolver is the system resolver")
	}
	empty, _ := New(nil, true)
	if !empty.System() {
		t.Fatal("no servers means the system resolver")
	}
	res, err := empty.Lookup(context.Background(), "[::1]")
	if err != nil || res.Source != "literal" || res.Addrs[0] != netip.IPv6Loopback() {
		t.Fatalf("literal: %+v %v", res, err)
	}
	ordered := orderAddrs([]netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("1.2.3.4")})
	if !ordered[0].Is4() {
		t.Fatal("IPv4 must come first")
	}
}

// Every server's failure stays an error, so a caller can tell a device
// without a route from other failures.
func TestServerErrorsKeepTheCause(t *testing.T) {
	err := fmt.Errorf("resolving vpn.mozilla.org failed: %w", serverErrors{
		fmt.Errorf("https://1.1.1.1/dns-query: %w", context.DeadlineExceeded),
		fmt.Errorf("https://9.9.9.9/dns-query: %w", syscall.ENETUNREACH),
	})
	var errno syscall.Errno
	if !errors.As(err, &errno) || errno != syscall.ENETUNREACH {
		t.Fatalf("the cause is lost: %v", err)
	}
	if !strings.Contains(err.Error(), "https://1.1.1.1/dns-query: context deadline exceeded; https://9.9.9.9/dns-query:") {
		t.Fatalf("text: %v", err)
	}
}

// A wait shorter than the servers' time does not cut the name short: when
// they all fail the system still answers, as it did not on a network where
// the DNS over HTTPS servers hung (the relay was used for nothing).
func TestDialWithinLeavesTheNameItsOwnTime(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	var asked atomic.Int32
	srv := &fakeServer{delay: 400 * time.Millisecond}
	r := withFakes(srv, "127.0.0.1", &asked)
	start := time.Now()
	conn, err := r.DialWithin(context.Background(), 200*time.Millisecond, "tcp", net.JoinHostPort("a.example", port))
	if err != nil {
		t.Fatalf("after %s: %v", time.Since(start), err)
	}
	conn.Close()
	if took := time.Since(start); took < srv.delay {
		t.Fatalf("cut short after %s", took)
	}
	if srv.hits.Load() != 1 || asked.Load() != 1 {
		t.Fatalf("server asked %d times, system %d", srv.hits.Load(), asked.Load())
	}
}

// The wait does limit the connection: an address that does not answer gives
// up within it, not within the caller's time.
func TestDialWithinLimitsTheConnection(t *testing.T) {
	r, err := New([]string{"udp://127.0.0.1:9"}, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	// 192.0.2.0/24 is reserved for documentation: nothing answers there.
	conn, err := r.DialWithin(ctx, 300*time.Millisecond, "tcp", "192.0.2.1:9")
	if err == nil {
		conn.Close()
		t.Skip("this network answers for 192.0.2.1")
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("gave up after %s", took)
	}
}

// fakeServer answers after a delay, or fails.
type fakeServer struct {
	delay time.Duration
	addr  string
	ttl   time.Duration
	hits  atomic.Int32
}

func (f *fakeServer) lookup(ctx context.Context, _ string) ([]netip.Addr, time.Duration, error) {
	f.hits.Add(1)
	select {
	case <-time.After(f.delay):
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	}
	if f.addr == "" {
		return nil, 0, errors.New("blocked")
	}
	ttl := f.ttl
	if ttl == 0 {
		ttl = time.Minute
	}
	return []netip.Addr{netip.MustParseAddr(f.addr)}, ttl, nil
}

// lookup6 answers the fake's address when it is an IPv6 one.
func (f *fakeServer) lookup6(ctx context.Context, host string) ([]netip.Addr, time.Duration, error) {
	addrs, ttl, err := f.lookup(ctx, host)
	return KeepFamily("ip6", addrs), ttl, err
}

func (f *fakeServer) exchange(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("not used")
}

func (f *fakeServer) String() string { return "fake" }

// withFakes is a resolver with one fake server and a fake system.
func withFakes(srv *fakeServer, system string, asked *atomic.Int32) *Resolver {
	return &Resolver{
		servers:  []server{srv},
		fallback: true,
		cache:    make(map[string]cacheEntry),
		system: func(context.Context, string) (Result, error) {
			asked.Add(1)
			return Result{Addrs: []netip.Addr{netip.MustParseAddr(system)}, Source: "system"}, nil
		},
	}
}

func TestFastServersAreNotJoinedByTheSystem(t *testing.T) {
	var asked atomic.Int32
	r := withFakes(&fakeServer{addr: "203.0.113.1"}, "203.0.113.9", &asked)
	res, err := r.Lookup(context.Background(), "a.example")
	if err != nil || res.Addrs[0].String() != "203.0.113.1" {
		t.Fatalf("got %+v %v", res, err)
	}
	if asked.Load() != 0 {
		t.Fatal("the system was asked")
	}
}

// Where a network blocks the servers, a name does not wait for them: the
// system answers after systemAfter, and at once while they are known to fail.
func TestSlowServersDoNotHoldTheSystemsAnswer(t *testing.T) {
	var asked atomic.Int32
	srv := &fakeServer{delay: 1500 * time.Millisecond}
	r := withFakes(srv, "203.0.113.9", &asked)
	start := time.Now()
	res, err := r.Lookup(context.Background(), "a.example")
	if err != nil || res.Addrs[0].String() != "203.0.113.9" || res.Source != "system (fallback)" {
		t.Fatalf("got %+v %v", res, err)
	}
	if took := time.Since(start); took < systemAfter || took > systemAfter+time.Second {
		t.Fatalf("took %s", took)
	}
	// Kept for a while.
	if res, _ := r.Lookup(context.Background(), "a.example"); !res.Cached {
		t.Fatalf("not cached: %+v", res)
	}
	// Once the servers have failed, another name does not wait.
	time.Sleep(srv.delay)
	start = time.Now()
	if _, err := r.Lookup(context.Background(), "b.example"); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > systemAfter/2 {
		t.Fatalf("the second name waited %s", took)
	}
}

// The system's block page is not taken over a real answer on its way, and is
// only used when the servers fail.
func TestABlockPageWaitsForTheServers(t *testing.T) {
	var asked atomic.Int32
	r := withFakes(&fakeServer{delay: 1200 * time.Millisecond, addr: "203.0.113.1"}, "10.10.34.35", &asked)
	res, err := r.Lookup(context.Background(), "blocked.example")
	if err != nil || res.Addrs[0].String() != "203.0.113.1" {
		t.Fatalf("got %+v %v", res, err)
	}
	if asked.Load() != 1 {
		t.Fatalf("system was asked %d times; want 1", asked.Load())
	}
}

func TestSlowServersDoNotHoldIPv6SystemsAnswer(t *testing.T) {
	var asked atomic.Int32
	srv := &fakeServer{delay: 1500 * time.Millisecond, addr: "203.0.113.1"}
	r := withFakes(srv, "203.0.113.9", &asked)
	r.system = func(context.Context, string) (Result, error) {
		asked.Add(1)
		return Result{Addrs: []netip.Addr{
			netip.MustParseAddr("203.0.113.9"),
			netip.MustParseAddr("2001:db8::9"),
		}, Source: "system"}, nil
	}

	start := time.Now()
	res, err := r.LookupIPv6(context.Background(), "v6.example")
	if err != nil || len(res.Addrs) != 1 || res.Addrs[0] != netip.MustParseAddr("2001:db8::9") || res.Source != "system (fallback)" {
		t.Fatalf("IPv6 fallback = %+v, %v", res, err)
	}
	if took := time.Since(start); took < systemAfter || took > systemAfter+time.Second {
		t.Fatalf("IPv6 fallback took %s; want the systemAfter path", took)
	}
	res, err = r.LookupIPv6(context.Background(), "v6.example")
	if err != nil || !res.Cached || len(res.Addrs) != 1 || asked.Load() != 1 {
		t.Fatalf("cached IPv6 fallback = %+v, %v; system requests=%d", res, err, asked.Load())
	}
}

func TestSystemBlockPageFallbackIsNotCached(t *testing.T) {
	var asked atomic.Int32
	r := withFakes(&fakeServer{delay: 1200 * time.Millisecond}, "10.10.34.35", &asked)
	res, err := r.Lookup(context.Background(), "blocked.example")
	if err != nil || res.Addrs[0].String() != "10.10.34.35" {
		t.Fatalf("got %+v %v", res, err)
	}
	if again, _ := r.Lookup(context.Background(), "blocked.example"); again.Cached {
		t.Fatal("a block page was cached")
	}
}

func TestIsBlockPage(t *testing.T) {
	for addr, want := range map[string]bool{
		"10.10.34.35":                 true,
		"127.0.0.1":                   true,
		"192.168.1.1":                 true,
		"2001:4188:2:600:10:10:34:36": true,
		"151.101.1.91":                false,
		"2a04:4e42::347":              false,
	} {
		if got := IsBlockPage(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}

// A lookup the servers all failed says whether turning the system's DNS on
// could help: only when it is off.
func TestServersOnlyFailure(t *testing.T) {
	failing := func(fallback bool, system error) *Resolver {
		return &Resolver{
			servers:  []server{&fakeServer{}},
			fallback: fallback,
			cache:    make(map[string]cacheEntry),
			system: func(context.Context, string) (Result, error) {
				return Result{}, system
			},
		}
	}
	_, err := failing(false, nil).Lookup(context.Background(), "a.example")
	if !errors.Is(err, ErrServersOnly) || !strings.Contains(err.Error(), "resolving a.example failed") {
		t.Fatalf("servers alone: %v", err)
	}
	if _, err := failing(false, nil).LookupIPv6(context.Background(), "a.example"); !errors.Is(err, ErrServersOnly) {
		t.Fatalf("servers alone, IPv6: %v", err)
	}
	_, err = failing(true, errors.New("no network")).Lookup(context.Background(), "a.example")
	if err == nil || errors.Is(err, ErrServersOnly) {
		t.Fatalf("with the system's DNS: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := failing(false, nil).Lookup(ctx, "a.example"); errors.Is(err, ErrServersOnly) {
		t.Fatalf("cancelled: %v", err)
	}
}

// The cache keeps no more than maxCacheEntries: expired entries go first, a
// fresh one stays, and an existing name is replaced in place.
func TestCacheIsBounded(t *testing.T) {
	r := &Resolver{cache: make(map[string]cacheEntry)}
	addr := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	result := Result{Addrs: addr, Source: "test"}

	for i := range maxCacheEntries {
		r.remember(fmt.Sprintf("old%d.example", i), result, -time.Minute) // already expired
	}
	if len(r.cache) != maxCacheEntries {
		t.Fatalf("%d entries, want %d", len(r.cache), maxCacheEntries)
	}
	r.remember("fresh.example", result, time.Minute)
	if len(r.cache) > maxCacheEntries {
		t.Fatalf("%d entries after the cache was full, want at most %d", len(r.cache), maxCacheEntries)
	}
	if _, ok := r.cache["fresh.example"]; !ok {
		t.Fatal("the new entry was not kept")
	}
	if len(r.cache) != 1 {
		t.Errorf("%d entries, want only the fresh one once the expired ones left", len(r.cache))
	}

	// Full of entries that are all still valid: one makes room, the new
	// entry is kept, and the size holds.
	for i := range 3 * maxCacheEntries {
		r.remember(fmt.Sprintf("live%d.example", i), result, time.Hour)
		if len(r.cache) > maxCacheEntries {
			t.Fatalf("%d entries after %d lookups, want at most %d", len(r.cache), i+1, maxCacheEntries)
		}
	}
	last := fmt.Sprintf("live%d.example", 3*maxCacheEntries-1)
	if _, ok := r.cache[last]; !ok {
		t.Error("the newest entry was dropped")
	}

	// A name already cached is replaced, and evicts nothing.
	n := len(r.cache)
	r.remember(last, Result{Addrs: addr, Source: "again"}, time.Hour)
	if len(r.cache) != n || r.cache[last].source != "again" {
		t.Errorf("replacing a cached name changed the cache: %d entries, source %q", len(r.cache), r.cache[last].source)
	}
}

// After a network change the DNS-over-HTTPS servers' idle connections go
// (CloseIdle): the next query opens one on the new network.
func TestCloseIdleOpensANewConnection(t *testing.T) {
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", dohContentType)
		_, _ = w.Write(answerFor(t, body, [4]byte{192, 0, 2, 7}, 120))
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	old := newDoHClient
	newDoHClient = srv.Client
	t.Cleanup(func() { newDoHClient = old })
	r, err := New([]string{srv.URL + "/dns-query"}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"a.example", "b.example"} {
		if _, err := r.Lookup(context.Background(), host); err != nil {
			t.Fatal(err)
		}
	}
	if conns.Load() != 1 {
		t.Fatalf("connections before the change: %d", conns.Load())
	}
	r.CloseIdle()
	if _, err := r.Lookup(context.Background(), "c.example"); err != nil {
		t.Fatal(err)
	}
	if conns.Load() != 2 {
		t.Fatalf("connections after CloseIdle: %d, want 2", conns.Load())
	}
}

// An expired answer is still given when the servers fail or are slow
// (serve-stale), and the slow fresh answer replaces it once it comes; one
// expired longer than maxStale is not.
func TestExpiredAnswerIsUsedWhenNoFreshOneComesInTime(t *testing.T) {
	srv := &fakeServer{}
	r := &Resolver{servers: []server{srv}, cache: make(map[string]cacheEntry)}
	expired := func(ago time.Duration) {
		r.mu.Lock()
		r.cache["stale.example"] = cacheEntry{addrs: []netip.Addr{netip.MustParseAddr("203.0.113.20")}, source: "fake", expires: time.Now().Add(-ago)}
		r.mu.Unlock()
	}

	expired(time.Hour)
	res, err := r.Lookup(context.Background(), "stale.example")
	if err != nil || !res.Cached || res.Addrs[0].String() != "203.0.113.20" {
		t.Fatalf("servers failing: got %+v %v, want the expired answer", res, err)
	}

	srv.addr, srv.delay = "203.0.113.21", staleAfter+time.Second
	start := time.Now()
	res, err = r.Lookup(context.Background(), "stale.example")
	if err != nil || res.Addrs[0].String() != "203.0.113.20" || time.Since(start) > staleAfter+500*time.Millisecond {
		t.Fatalf("slow servers: got %+v %v after %s, want the expired answer after %s", res, err, time.Since(start), staleAfter)
	}
	time.Sleep(1500 * time.Millisecond)
	if res, err := r.Lookup(context.Background(), "stale.example"); err != nil || res.Addrs[0].String() != "203.0.113.21" {
		t.Fatalf("after the slow answer came: got %+v %v, want it cached", res, err)
	}

	srv.addr, srv.delay = "", 0
	expired(maxStale + time.Minute)
	if res, err := r.Lookup(context.Background(), "stale.example"); err == nil {
		t.Fatalf("an answer expired past maxStale was used: %+v", res)
	}
}

// Callers of an expired name while its fresh lookup still runs wait for
// that one: on a weak network each retry started another lookup on every
// server.
func TestExpiredNameIsLookedUpOnceAtATime(t *testing.T) {
	srv := &fakeServer{addr: "203.0.113.21", delay: staleAfter + 500*time.Millisecond}
	r := &Resolver{servers: []server{srv}, cache: make(map[string]cacheEntry)}
	r.cache["stale.example"] = cacheEntry{addrs: []netip.Addr{netip.MustParseAddr("203.0.113.20")}, source: "fake", expires: time.Now().Add(-time.Hour)}
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if res, err := r.Lookup(context.Background(), "stale.example"); err != nil || res.Addrs[0].String() != "203.0.113.20" {
				t.Errorf("got %+v %v, want the expired answer", res, err)
			}
		})
	}
	wg.Wait()
	if n := srv.hits.Load(); n != 1 {
		t.Fatalf("%d fresh lookups for one expired name, want 1", n)
	}
	time.Sleep(time.Second)
	if res, err := r.Lookup(context.Background(), "stale.example"); err != nil || res.Addrs[0].String() != "203.0.113.21" {
		t.Fatalf("after the fresh answer came: got %+v %v", res, err)
	}
}

// LookupIPv6 uses an expired IPv6 answer as Lookup does, under its own key.
func TestExpiredIPv6AnswerIsUsedWhenServersFail(t *testing.T) {
	srv := &fakeServer{}
	r := &Resolver{servers: []server{srv}, cache: make(map[string]cacheEntry)}
	r.cache[ipv6Key+"stale.example"] = cacheEntry{addrs: []netip.Addr{netip.MustParseAddr("2001:db8::20")}, source: "fake", expires: time.Now().Add(-time.Hour)}
	res, err := r.LookupIPv6(context.Background(), "stale.example")
	if err != nil || !res.Cached || res.Addrs[0].String() != "2001:db8::20" {
		t.Fatalf("servers failing: got %+v %v, want the expired IPv6 answer", res, err)
	}
	if _, err := r.Lookup(context.Background(), "stale.example"); err == nil {
		t.Fatal("the IPv6 entry answered an IPv4 lookup")
	}
}
