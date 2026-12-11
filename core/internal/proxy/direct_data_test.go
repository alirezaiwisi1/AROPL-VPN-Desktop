package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/armanlife/arman-vpn-client/core/internal/resolver"
)

// With directData Mozilla's server is reached directly though WARP (an
// upstream proxy) is set, which then carries only the control plane; where
// the direct way fails, the dial goes through WARP and directData ends.
func TestDirectDataPastUpstream(t *testing.T) {
	fixture := httptest.NewUnstartedServer(nil)
	fixture.StartTLS()
	t.Cleanup(fixture.Close)
	pool := x509.NewCertPool()
	pool.AddCert(fixture.Certificate())
	previous := upstreamRoots.Load()
	upstreamRoots.Store(pool)
	t.Cleanup(func() { upstreamRoots.Store(previous) })
	config := fixture.TLS.Clone()
	config.NextProtos = []string{alpnH2}
	server, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		for {
			conn, err := server.Accept()
			if err != nil {
				return
			}
			go func() { _ = conn.(*tls.Conn).Handshake() }()
		}
	}()
	// The "WARP": an HTTP CONNECT proxy that reaches the server whatever is asked.
	var throughProxy atomic.Int32
	warp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = warp.Close() })
	go func() {
		for {
			conn, err := warp.Accept()
			if err != nil {
				return
			}
			throughProxy.Add(1)
			go func() {
				defer conn.Close()
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
					return
				}
				up, err := net.Dial("tcp", server.Addr().String())
				if err != nil {
					return
				}
				defer up.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
				go func() { _, _ = io.Copy(up, conn) }()
				_, _ = io.Copy(conn, up)
			}()
		}
	}()
	if err := resolver.SetUpstreamProxy("http", warp.Addr().String(), "", ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resolver.SetUpstreamProxy("", "", "", ""); SetDirectData(false) })
	// A closed port: nothing answers there directly.
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := closed.Addr().String()
	_ = closed.Close()

	dial := func(host string) {
		t.Helper()
		u, _ := url.Parse("https://" + host)
		conn, _, err := dialUpstreamTLS(t.Context(), u, host)
		if err != nil {
			t.Fatalf("dial %s: %v", host, err)
		}
		_ = conn.Close()
	}
	SetDirectData(true)
	dial(server.Addr().String())
	if n := throughProxy.Load(); n != 0 || !DirectData() {
		t.Fatalf("direct way works: %d through WARP, direct=%t", n, DirectData())
	}
	dial(dead)
	if n := throughProxy.Load(); n != 1 || DirectData() {
		t.Fatalf("direct way dead: %d through WARP, direct=%t", n, DirectData())
	}
}
