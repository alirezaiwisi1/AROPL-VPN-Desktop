package resolver

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// httpsAnswer replies to query with a CNAME and an HTTPS record carrying
// key (none: a record without ech), or with no record for other names.
func httpsAnswer(t *testing.T, query []byte, key []byte, truncate bool) []byte {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil {
		t.Errorf("bad query: %v", err)
		return nil
	}
	reply := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: msg.Header.ID, Response: true, RecursionAvailable: true, Truncated: truncate},
		Questions: msg.Questions,
	}
	q := msg.Questions[0]
	if q.Type == dnsmessage.TypeHTTPS && q.Name.String() == "relay.example." && !truncate {
		target := dnsmessage.MustNewName("edge.example.")
		var params []dnsmessage.SVCParam
		params = append(params, dnsmessage.SVCParam{Key: dnsmessage.SVCParamALPN, Value: []byte("\x02h2")})
		if key != nil {
			params = append(params, dnsmessage.SVCParam{Key: dnsmessage.SVCParamECH, Value: key})
		}
		reply.Answers = []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.CNAMEResource{CNAME: target},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: target, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET, TTL: 300},
				Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{
					Priority: 1, Target: dnsmessage.MustNewName("."), Params: params,
				}},
			},
		}
	}
	packed, err := reply.Pack()
	if err != nil {
		t.Errorf("packing reply: %v", err)
	}
	return packed
}

// startECHDNS serves key over UDP (truncated, so the client asks again
// over TCP, when overTCP) and TCP on one port.
func startECHDNS(t *testing.T, key []byte, overTCP bool) string {
	t.Helper()
	// One port for both, and the system cannot choose it: a port free for one
	// may be reserved for the other (Windows' excluded port ranges, long runs of
	// them side by side, which the ports it hands out in order stay inside).
	var pc net.PacketConn
	var ln net.Listener
	for tries := 0; pc == nil; tries++ {
		address := fmt.Sprintf("127.0.0.1:%d", 20000+rand.IntN(25000))
		var err error
		ln, err = net.Listen("tcp", address)
		if err == nil {
			pc, err = net.ListenPacket("udp", address)
			if err != nil {
				ln.Close()
			}
		}
		if err != nil && tries == 100 {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { pc.Close() })
	t.Cleanup(func() { ln.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(httpsAnswer(t, buf[:n], key, overTCP), addr)
		}
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var size [2]byte
			if _, err := io.ReadFull(conn, size[:]); err == nil {
				query := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(conn, query); err == nil {
					reply := httpsAnswer(t, query, key, false)
					_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
				}
			}
			conn.Close()
		}
	}()
	return pc.LocalAddr().String()
}

func noECHFallback(t *testing.T) {
	old := echFallback
	echFallback = func() []server { return nil }
	t.Cleanup(func() { echFallback = old })
}

// The key comes from the HTTPS record at the end of a CNAME chain, over
// UDP, over TCP when the UDP answer is truncated, and over DNS over HTTPS.
func TestLookupECH(t *testing.T) {
	noECHFallback(t)
	key := []byte{0, 3, 1, 2, 3}
	doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", dohContentType)
		_, _ = w.Write(httpsAnswer(t, body, key, false))
	}))
	t.Cleanup(doh.Close)
	old := newDoHClient
	newDoHClient = doh.Client
	t.Cleanup(func() { newDoHClient = old })

	for name, spec := range map[string]string{
		"udp":   startECHDNS(t, key, false),
		"tcp":   startECHDNS(t, key, true),
		"https": doh.URL + "/dns-query",
	} {
		r, err := New([]string{spec}, false)
		if err != nil {
			t.Fatal(err)
		}
		got, ttl, err := r.LookupECH(context.Background(), "Relay.Example.")
		if err != nil || string(got) != string(key) || ttl.Seconds() != 300 {
			t.Errorf("%s: key %v ttl %v err %v", name, got, ttl, err)
		}
	}
}

// A record without ech, or no record, is ErrNoECH.
func TestLookupECHWithoutAKey(t *testing.T) {
	noECHFallback(t)
	r, err := New([]string{startECHDNS(t, nil, false)}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"relay.example", "other.example"} {
		if _, _, err := r.LookupECH(context.Background(), host); !errors.Is(err, ErrNoECH) {
			t.Errorf("%s: %v", host, err)
		}
	}
}

// With configured servers the fallback ones come only after them, and only
// when dns.fallback_to_system allows; with no resolver (the system's) only
// they are asked.
func TestECHServersAddTheFallbackOnes(t *testing.T) {
	names := func(servers []server) (out []string) {
		for _, s := range servers {
			out = append(out, s.String())
		}
		return out
	}
	r, err := New([]string{"udp://1.1.1.1", "9.9.9.9"}, true)
	if err != nil {
		t.Fatal(err)
	}
	first, then := r.echServers()
	if got, want := names(first), []string{"1.1.1.1", "9.9.9.9"}; !slices.Equal(got, want) {
		t.Fatalf("first %v, want %v", got, want)
	}
	if got, want := names(then), []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query", "8.8.8.8"}; !slices.Equal(got, want) {
		t.Fatalf("then %v, want %v", got, want)
	}
	strict, err := New([]string{"9.9.9.9"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, then := strict.echServers(); len(then) != 0 {
		t.Fatalf("without fallback_to_system the name goes to %v", names(then))
	}
	if first, then := (*Resolver)(nil).echServers(); len(first) != len(echFallbackSpecs) || len(then) != 0 {
		t.Fatalf("the system resolver asks %v then %v", names(first), names(then))
	}
}

// A working configured server is the only one asked: the relay's name does
// not reach the public fallback servers beside it. When it fails, they are
// asked only if fallback_to_system allows.
func TestLookupECHKeepsTheNameOnTheConfiguredServers(t *testing.T) {
	key := []byte{0, 3, 1, 2, 3}
	var asked atomic.Int32
	fallback := startECHDNSCounting(t, key, &asked)
	old := echFallback
	echFallback = func() []server {
		s, err := parseServer("udp://" + fallback)
		if err != nil {
			t.Fatal(err)
		}
		return []server{s}
	}
	t.Cleanup(func() { echFallback = old })

	r, err := New([]string{startECHDNS(t, key, false)}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.LookupECH(context.Background(), "relay.example"); err != nil {
		t.Fatal(err)
	}
	if n := asked.Load(); n != 0 {
		t.Fatalf("the fallback server was asked %d times beside a working one", n)
	}

	dead, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.LocalAddr().String()
	dead.Close()
	strict, err := New([]string{deadAddr}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := strict.LookupECH(context.Background(), "relay.example"); err == nil {
		t.Fatal("a dead server gave a key")
	}
	if n := asked.Load(); n != 0 {
		t.Fatalf("without fallback_to_system the fallback server was asked %d times", n)
	}
	loose, err := New([]string{deadAddr}, true)
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := loose.LookupECH(context.Background(), "relay.example"); err != nil || string(got) != string(key) {
		t.Fatalf("fallback key %v err %v", got, err)
	}
	if asked.Load() == 0 {
		t.Fatal("the fallback server was not asked after the configured one failed")
	}
}

// startECHDNSCounting serves key over UDP and counts the queries.
func startECHDNSCounting(t *testing.T, key []byte, asked *atomic.Int32) string {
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
			asked.Add(1)
			_, _ = pc.WriteTo(httpsAnswer(t, buf[:n], key, false), addr)
		}
	}()
	return pc.LocalAddr().String()
}
