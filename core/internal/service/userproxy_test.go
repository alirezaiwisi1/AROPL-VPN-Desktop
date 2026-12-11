package service

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/armanlife/arman-vpn-client/core/internal/logx"
)

// In the phone's VPN mode the engine opens no listener of its own for other
// apps: only the TUN listener, with its random login, reaches it.
func TestEngineWithoutUserProxyOpensNoListener(t *testing.T) {
	d := newTestDaemon(t)
	addTestAccount(t, d, "a")
	for _, open := range []bool{false, true} {
		d.SetUserProxy(open)
		e, err := d.startEngine()
		if err != nil {
			t.Fatal(err)
		}
		if got := e.listenAddr() != ""; got != open {
			t.Fatalf("user proxy %v: listener open %v", open, got)
		}
		if e.tunSOCKS == nil {
			t.Fatal("the TUN server must exist either way")
		}
		e.stop()
	}
}

// In VPN mode a listener the user shares with other devices (0.0.0.0, for a
// phone or laptop on the same Wi-Fi) stays open; a loopback one stays closed.
// The warning about no password is logged only for a listener that is open.
func TestVPNModeKeepsSharedListener(t *testing.T) {
	d := newTestDaemon(t)
	addTestAccount(t, d, "a")
	d.SetUserProxy(false)
	for _, tc := range []struct {
		listen string
		open   bool
	}{{"127.0.0.1:0", false}, {"localhost:0", false}, {"", false}, {"0.0.0.0:0", true}} {
		// Under the lock: the last engine's goroutines may still read it.
		d.mu.Lock()
		d.cfg.Proxy.Listen = tc.listen
		d.mu.Unlock()
		var logs bytes.Buffer
		logx.SetOutput(&logs)
		e, err := d.startEngine()
		logx.SetOutput(io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if got := e.listenAddr() != ""; got != tc.open {
			t.Errorf("listen %s in VPN mode: listener open %v, want %v", tc.listen, got, tc.open)
		}
		if warned := strings.Contains(logs.String(), "without a password"); warned != tc.open {
			t.Errorf("listen %s: no-password warning %v, want %v", tc.listen, warned, tc.open)
		}
		e.stop()
	}
}

// A shared port another program holds does not stop the VPN: the engine
// starts without the listener. Proxy mode still reports the taken port.
func TestVPNModeStartsWhenSharedPortIsTaken(t *testing.T) {
	d := newTestDaemon(t)
	addTestAccount(t, d, "a")
	taken, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	d.cfg.Proxy.Listen = taken.Addr().String()
	d.SetUserProxy(false)
	e, err := d.startEngine()
	if err != nil {
		t.Fatalf("VPN mode with the shared port taken: %v", err)
	}
	if e.listenAddr() != "" {
		t.Error("a listener opened on a taken port")
	}
	e.stop()
	d.SetUserProxy(true)
	if _, err := d.startEngine(); !IsAddressInUse(err) {
		t.Fatalf("proxy mode with the port taken: %v", err)
	}
}
