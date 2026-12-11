package service

import (
	"errors"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
)

// The app, the notification and the widget show "connected" by this one
// rule; it is the rule the app had (CoreStatus.confirmedBy).
func TestConfirmedRule(t *testing.T) {
	started := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	passed := &proxy.ConnectionTestResult{OK: true, At: started.Add(time.Second)}
	failedTest := &proxy.ConnectionTestResult{OK: false, At: started.Add(time.Second)}
	gone := errors.New("connecting to Mozilla: timeout")
	type in struct {
		phase     string
		pending   bool
		failure   string
		noNetwork bool
		test      *proxy.ConnectionTestResult
		changedAt time.Time
		wakeAt    time.Time
		wakeErr   error
	}
	for _, c := range []struct {
		name string
		in   in
		want bool
	}{
		{"passed after the start", in{phase: PhaseRunning, test: passed}, true},
		{"no test yet", in{phase: PhaseRunning}, false},
		{"test failed", in{phase: PhaseRunning, test: failedTest}, false},
		{"test before the proxy started", in{phase: PhaseRunning, test: &proxy.ConnectionTestResult{OK: true, At: started.Add(-time.Second)}}, false},
		{"network changed after the test", in{phase: PhaseRunning, test: passed, changedAt: started.Add(2 * time.Second)}, false},
		{"network changed before the test", in{phase: PhaseRunning, test: passed, changedAt: started}, true},
		{"connect pending", in{phase: PhaseRunning, pending: true, test: passed}, false},
		{"connect given up", in{phase: PhaseRunning, failure: "timeout", test: passed}, false},
		{"no network", in{phase: PhaseRunning, noNetwork: true, test: passed}, false},
		{"not running", in{phase: PhaseStarting, test: passed}, false},
		{"Mozilla failed after the test", in{phase: PhaseRunning, test: passed, wakeAt: started.Add(3 * time.Second), wakeErr: gone}, false},
		{"Mozilla failed before the test", in{phase: PhaseRunning, test: passed, wakeAt: started, wakeErr: gone}, true},
	} {
		got := confirmed(c.in.phase, c.in.pending, c.in.failure, c.in.noNetwork, c.in.test, started, c.in.changedAt, c.in.wakeAt, c.in.wakeErr)
		if got != c.want {
			t.Errorf("%s: confirmed = %t, want %t", c.name, got, c.want)
		}
	}
}
