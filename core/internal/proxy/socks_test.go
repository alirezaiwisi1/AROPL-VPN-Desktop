package proxy

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHandshakeSOCKS5DomainConnect(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	errCh := make(chan error, 1)
	go func() {
		_, err := client.Write([]byte{socksVersion5, 0x01, socksAuthNoAuth})
		if err != nil {
			errCh <- err
			return
		}

		reply := make([]byte, 2)
		_, err = io.ReadFull(client, reply)
		if err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(reply, []byte{socksVersion5, socksAuthNoAuth}) {
			errCh <- errors.New("unexpected auth reply")
			return
		}
		_, err = client.Write([]byte{
			socksVersion5, socksCmdConnect, 0x00, socksAtypDomain, 0x0b,
			'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm',
			0x01, 0xbb,
		})
		if err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	target, replyCode, err := handshakeSOCKS5(server)
	if err != nil {
		t.Fatalf("handshakeSOCKS5 returned error: %v", err)
	}
	if replyCode != socksReplySuccess {
		t.Fatalf("expected success code, got %d", replyCode)
	}
	if target != "example.com:443" {
		t.Fatalf("expected target example.com:443, got %q", target)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("client goroutine failed: %v", err)
	}
}

func TestHandshakeSOCKS5RejectsUnsupportedMethod(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	errCh := make(chan error, 1)
	go func() {
		if _, err := client.Write([]byte{socksVersion5, 0x01, 0x02}); err != nil {
			errCh <- err
			return
		}
		reply := make([]byte, 2)
		_, err := io.ReadFull(client, reply)
		if err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(reply, []byte{socksVersion5, socksAuthNoAccept}) {
			errCh <- errors.New("unexpected auth rejection reply")
			return
		}
		errCh <- nil
	}()

	_, _, err := handshakeSOCKS5(server)
	if err == nil || !strings.Contains(err.Error(), "no supported SOCKS auth methods") {
		t.Fatalf("expected unsupported auth error, got %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("client goroutine failed: %v", err)
	}
}

func TestHandshakeSOCKS5RejectsUnsupportedCommand(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		_, _ = client.Write([]byte{socksVersion5, 0x01, socksAuthNoAuth})
		reply := make([]byte, 2)
		_, _ = io.ReadFull(client, reply)
		_, _ = client.Write([]byte{
			socksVersion5, 0x03, 0x00, socksAtypIPv4, 127, 0, 0, 1, 0x00, 0x50,
		})
	}()

	_, replyCode, err := handshakeSOCKS5(server)
	if err == nil {
		t.Fatal("expected unsupported command error")
	}
	if replyCode != socksReplyCmdUnsup {
		t.Fatalf("expected command unsupported reply code, got %d", replyCode)
	}
}

func TestSocksServerAllowsConcurrentClients(t *testing.T) {
	t.Parallel()

	server := &SOCKSServer{upstream: &fakeTunnelOpener{delay: 50 * time.Millisecond}}

	runClient := func() error {
		client, conn := net.Pipe()
		defer client.Close()

		done := make(chan struct{})
		go func() {
			server.handleConn(conn)
			close(done)
		}()

		if _, err := client.Write([]byte{socksVersion5, 0x01, socksAuthNoAuth}); err != nil {
			return err
		}

		reply := make([]byte, 12)
		if _, err := io.ReadFull(client, reply[:2]); err != nil {
			return err
		}
		if !bytes.Equal(reply[:2], []byte{socksVersion5, socksAuthNoAuth}) {
			return errors.New("unexpected auth reply")
		}
		if _, err := client.Write([]byte{
			socksVersion5, socksCmdConnect, 0x00, socksAtypDomain, 0x0b,
			'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm',
			0x01, 0xbb,
		}); err != nil {
			return err
		}
		if _, err := io.ReadFull(client, reply[:10]); err != nil {
			return err
		}
		if reply[1] != socksReplySuccess {
			return errors.New("unexpected connect reply")
		}

		_ = client.Close()
		<-done
		return nil
	}

	errCh := make(chan error, 2)
	go func() { errCh <- runClient() }()
	go func() { errCh <- runClient() }()

	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("client %d failed: %v", i, err)
		}
	}

	opener := server.upstream.(*fakeTunnelOpener)
	if opener.max.Load() < 2 {
		t.Fatalf("expected concurrent tunnel opens, max=%d", opener.max.Load())
	}
}

func TestSocksServerRejectsWhenConnectionLimitReached(t *testing.T) {
	t.Parallel()

	server := &SOCKSServer{connSlots: make(chan struct{}, 1)}
	server.connSlots <- struct{}{}

	client, conn := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		server.handleConn(conn)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("server did not reject connection at limit")
	}

	buf := make([]byte, 1)
	if _, err := client.Read(buf); err == nil {
		t.Fatal("expected client side to observe closed connection")
	}
}

func TestSocksServerHandshakeTimeout(t *testing.T) {
	t.Parallel()

	server := &SOCKSServer{handshakeTimeout: 20 * time.Millisecond}
	client, conn := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		server.handleConn(conn)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("server did not close idle handshake connection")
	}
}

type refusingOpener struct{}

func (refusingOpener) OpenTunnel(string) (net.Conn, error) {
	return nil, &proxyConnectHTTPError{statusCode: http.StatusBadGateway, status: "502 Bad Gateway"}
}

// A port Mozilla's proxy refuses is reported to the client as "not allowed
// by ruleset" (0x02), other failures stay general failures.
func TestSocksServerReportsRefusedPort(t *testing.T) {
	t.Parallel()

	notices := &Notices{}
	server := &SOCKSServer{upstream: refusingOpener{}, Notices: notices}
	for port, want := range map[uint16]byte{9898: socksReplyNotAllow, 443: socksReplyFailure} {
		client, conn := net.Pipe()
		done := make(chan struct{})
		go func() {
			server.handleConn(conn)
			close(done)
		}()
		reply := make([]byte, 10)
		if _, err := client.Write([]byte{socksVersion5, 0x01, socksAuthNoAuth}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(client, reply[:2]); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write([]byte{socksVersion5, socksCmdConnect, 0x00, socksAtypIPv4, 203, 0, 113, 5, byte(port >> 8), byte(port)}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(client, reply[:10]); err != nil {
			t.Fatal(err)
		}
		if reply[1] != want {
			t.Fatalf("port %d: reply %d, want %d", port, reply[1], want)
		}
		_ = client.Close()
		<-done
	}
	// Only the refused port is a notice for the dashboard.
	got := notices.Since(time.Time{})
	if len(got) != 1 || got[0].Kind != NoticePort || got[0].Detail != "9898" || got[0].Count != 1 || len(got[0].Hosts) != 1 || got[0].Hosts[0] != "203.0.113.5" {
		t.Fatalf("notices %+v", got)
	}
}

// A request for UDP is refused as an unsupported command and noted.
func TestSocksServerNotesUDPRequest(t *testing.T) {
	t.Parallel()

	notices := &Notices{}
	server := &SOCKSServer{upstream: refusingOpener{}, Notices: notices}
	client, conn := net.Pipe()
	done := make(chan struct{})
	go func() {
		server.handleConn(conn)
		close(done)
	}()
	reply := make([]byte, 10)
	if _, err := client.Write([]byte{socksVersion5, 0x01, socksAuthNoAuth}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(client, reply[:2]); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte{socksVersion5, 0x03, 0x00, socksAtypIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(client, reply[:10]); err != nil {
		t.Fatal(err)
	}
	if reply[1] != socksReplyCmdUnsup {
		t.Fatalf("reply %d", reply[1])
	}
	_ = client.Close()
	<-done
	if got := notices.Since(time.Time{}); len(got) != 1 || got[0].Kind != NoticeCommand || got[0].Detail != "UDP" {
		t.Fatalf("notices %+v", got)
	}
}

// A name with a line break or a space is refused, over TCP and UDP: over
// HTTP/1.1 it would add lines to the CONNECT request that carries the pass.
func TestSOCKSRefusesNamesWithControlCharacters(t *testing.T) {
	for _, name := range []string{"a.example\r\nX-Injected: 1", "a b.example", "a\x00.example"} {
		in := append([]byte{byte(len(name))}, name...)
		if host, err := readSOCKSAddr(bytes.NewReader(in), socksAtypDomain); err == nil {
			t.Errorf("TCP name %q taken as %q", name, host)
		}
		datagram := append(append([]byte{0, 0, 0, socksAtypDomain}, in...), 0, 53, 'x')
		if target, _, ok := parseUDPRequest(datagram); ok {
			t.Errorf("UDP name %q taken as %q", name, target)
		}
	}
	in := append([]byte{byte(len("www.example.com"))}, "www.example.com"...)
	if host, err := readSOCKSAddr(bytes.NewReader(in), socksAtypDomain); err != nil || host != "www.example.com" {
		t.Fatalf("a plain name: host=%q err=%v", host, err)
	}
}

type helloOpener struct {
	target chan string
	first  chan []byte
}

func (o helloOpener) OpenTunnel(target string) (net.Conn, error) {
	o.target <- target
	ours, theirs := net.Pipe()
	go func() {
		buf := make([]byte, 5)
		_, _ = io.ReadFull(theirs, buf)
		o.first <- buf
		theirs.Close()
	}()
	return ours, nil
}

// A fake address an app kept from an earlier tunnel (the TUN's rule refuses
// it) is served by the name in its TLS hello, not refused.
func TestSocksServerServesForgottenFakeByTLSName(t *testing.T) {
	t.Parallel()

	opener := helloOpener{target: make(chan string, 1), first: make(chan []byte, 1)}
	server := &SOCKSServer{upstream: opener, Allow: func(host, port string) bool { return host == "v16m.tiktokcdn.com" }}
	client, conn := net.Pipe()
	defer client.Close()
	go server.handleConn(conn)

	reply := make([]byte, 10)
	if _, err := client.Write([]byte{socksVersion5, 0x01, socksAuthNoAuth}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(client, reply[:2]); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte{socksVersion5, socksCmdConnect, 0x00, socksAtypIPv4, 198, 18, 192, 51, 0x01, 0xbb}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(client, reply[:10]); err != nil {
		t.Fatal(err)
	}
	if reply[1] != socksReplySuccess {
		t.Fatalf("reply %d, want success", reply[1])
	}
	go func() { _ = tls.Client(client, &tls.Config{ServerName: "v16m.tiktokcdn.com"}).Handshake() }()
	select {
	case got := <-opener.target:
		if got != "v16m.tiktokcdn.com:443" {
			t.Fatalf("target %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no tunnel opened")
	}
	if first := <-opener.first; first[0] != 0x16 {
		t.Fatalf("upstream got %x, want the TLS hello", first)
	}
}

// A forgotten fake address is served only on HTTPS's port and only by a name
// the VPN carries: on another port it is refused at once (a server-first
// protocol would otherwise wait out helloWait), and a hello naming a site
// the VPN does not carry opens nothing.
func TestSocksServerForgottenFakeRefusals(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name string
		port [2]byte
		sni  string // sent after a success reply
	}{{"mail port", [2]byte{0x00, 143}, ""}, {"name not carried", [2]byte{0x01, 0xbb}, "blocked.example"}} {
		opener := helloOpener{target: make(chan string, 1), first: make(chan []byte, 1)}
		server := &SOCKSServer{upstream: opener, Allow: func(host, port string) bool { return host == "v16m.tiktokcdn.com" }}
		client, conn := net.Pipe()
		done := make(chan struct{})
		go func() { server.handleConn(conn); close(done) }()

		reply := make([]byte, 10)
		_ = client.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := client.Write([]byte{socksVersion5, 0x01, socksAuthNoAuth}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(client, reply[:2]); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write([]byte{socksVersion5, socksCmdConnect, 0x00, socksAtypIPv4, 198, 18, 192, 51, c.port[0], c.port[1]}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(client, reply[:10]); err != nil {
			t.Fatalf("%s: %v (held, not refused at once)", c.name, err)
		}
		if c.sni == "" {
			if reply[1] != socksReplyNotAllow {
				t.Fatalf("%s: reply %d, want %d", c.name, reply[1], socksReplyNotAllow)
			}
		} else {
			go func() { _ = tls.Client(client, &tls.Config{ServerName: c.sni}).Handshake() }()
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: connection held", c.name)
		}
		select {
		case got := <-opener.target:
			t.Fatalf("%s: opened %q", c.name, got)
		default:
		}
		client.Close()
	}
}
