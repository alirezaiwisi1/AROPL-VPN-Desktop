package proxy

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// keyRecorder records the client each tunnel was opened for.
type keyRecorder struct {
	mu   sync.Mutex
	keys []string
}

func (k *keyRecorder) OpenTunnel(authority string) (net.Conn, error) {
	return k.OpenTunnelForClient(authority, "")
}

func (k *keyRecorder) OpenTunnelForClient(_, key string) (net.Conn, error) {
	k.mu.Lock()
	k.keys = append(k.keys, key)
	k.mu.Unlock()
	return nil, errors.New("no tunnel")
}

// The connection test, exit check included, opens its tunnels as the
// phone's TUN traffic does, so the IP it shows is the one sites see (two
// tests in a row showed two IPs, round-robin over the connections).
func TestConnectionTestUsesTUNsConnection(t *testing.T) {
	k := &keyRecorder{}
	RunConnectionTest(k, "https://test.example/", time.Second, time.Second)
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.keys) < 2 {
		t.Fatalf("tunnels %q: the test and the exit check did not both open one", k.keys)
	}
	for _, key := range k.keys {
		if key != TunClientKey {
			t.Fatalf("tunnel opened for client %q, want %q", key, TunClientKey)
		}
	}
}
