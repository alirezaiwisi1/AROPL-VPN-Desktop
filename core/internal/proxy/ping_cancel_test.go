package proxy

import (
	"context"
	"errors"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type cancelPingSession struct {
	closed     chan struct{}
	closeOnce  sync.Once
	closeCount atomic.Int32
	opens      atomic.Int32
	open       func(int) (net.Conn, error)
}

func newCancelPingSession() *cancelPingSession {
	return &cancelPingSession{closed: make(chan struct{})}
}

func (s *cancelPingSession) OpenTunnel(string) (net.Conn, error) {
	attempt := int(s.opens.Add(1))
	if s.open != nil {
		return s.open(attempt)
	}
	<-s.closed
	return nil, errors.New("session closed")
}

func (s *cancelPingSession) Close() error {
	s.closeOnce.Do(func() {
		s.closeCount.Add(1)
		close(s.closed)
	})
	return nil
}

func replacePingSessionDialer(t *testing.T, dial func(context.Context, *url.URL, string, time.Duration) (proxySession, error)) {
	t.Helper()
	old := pingSessionDialer
	pingSessionDialer = dial
	t.Cleanup(func() { pingSessionDialer = old })
}

func TestTunnelMeterCancellationDuringDial(t *testing.T) {
	started := make(chan struct{})
	replacePingSessionDialer(t, func(ctx context.Context, _ *url.URL, _ string, _ time.Duration) (proxySession, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := TunnelMeter("token")(ctx, Candidate{Addr: "ping.example:443"})
		done <- err
	}()
	<-started
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("meter error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("meter did not stop after dial cancellation")
	}
}

func TestTunnelMeterCancellationDuringFirstAndSecondConnect(t *testing.T) {
	for _, blockedAttempt := range []int{1, 2} {
		t.Run(map[int]string{1: "first", 2: "second"}[blockedAttempt], func(t *testing.T) {
			session := newCancelPingSession()
			started := make(chan struct{}, 1)
			session.open = func(attempt int) (net.Conn, error) {
				if attempt < blockedAttempt {
					return nil, errors.New("temporary CONNECT failure")
				}
				started <- struct{}{}
				<-session.closed
				return nil, errors.New("session closed")
			}
			replacePingSessionDialer(t, func(context.Context, *url.URL, string, time.Duration) (proxySession, error) {
				return session, nil
			})

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				_, err := TunnelMeter("token")(ctx, Candidate{Addr: "ping.example:443"})
				done <- err
			}()
			<-started
			cancel()
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("meter error = %v, want context.Canceled", err)
				}
			case <-time.After(time.Second):
				t.Fatal("meter did not stop after CONNECT cancellation")
			}
			if got := session.opens.Load(); got != int32(blockedAttempt) {
				t.Fatalf("CONNECT attempts = %d, want %d", got, blockedAttempt)
			}
			if got := session.closeCount.Load(); got != 1 {
				t.Fatalf("underlying session closes = %d, want 1", got)
			}
		})
	}
}

func TestTunnelMeterTimeoutClosesSessionAndRemainsTimeout(t *testing.T) {
	session := newCancelPingSession()
	started := make(chan struct{}, 1)
	session.open = func(int) (net.Conn, error) {
		started <- struct{}{}
		<-session.closed
		return nil, context.DeadlineExceeded
	}
	replacePingSessionDialer(t, func(context.Context, *url.URL, string, time.Duration) (proxySession, error) {
		return session, nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := TunnelMeter("token")(ctx, Candidate{Addr: "ping.example:443"})
		done <- err
	}()
	<-started
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) || pingErrorText(err) != "timeout" {
			t.Fatalf("meter error = %v, display = %q; want timeout", err, pingErrorText(err))
		}
	case <-time.After(time.Second):
		t.Fatal("meter did not stop after its context deadline")
	}
	if got := session.closeCount.Load(); got != 1 {
		t.Fatalf("underlying session closes = %d, want 1", got)
	}
}

func TestPingLocationsCancellationDoesNotStartQueuedTargets(t *testing.T) {
	base := PingTargets(pingTestCountries())
	targets := make([]Candidate, 9)
	for i := range targets {
		targets[i] = base[i%len(base)]
	}
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{}, len(targets))
	var meterCalls atomic.Int32
	done := make(chan []LocationPing, 1)
	go func() {
		done <- PingLocations(ctx, targets, PingRun{Meter: func(ctx context.Context, _ Candidate) (time.Duration, error) {
			meterCalls.Add(1)
			started <- struct{}{}
			<-ctx.Done()
			return 0, ctx.Err()
		}})
	}()
	for range 8 {
		select {
		case <-started:
		case <-time.After(time.Second):
			cancel()
			t.Fatal("workers did not start the expected in-flight targets")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("PingLocations did not finish after cancellation")
	}
	if got := meterCalls.Load(); got != 8 {
		t.Fatalf("meter calls = %d, want only the 8 in-flight targets", got)
	}
	select {
	case <-started:
		t.Fatal("a queued target started after cancellation")
	default:
	}
}

func TestConcurrentTunnelMetersDoNotCloseEachOthersSessions(t *testing.T) {
	first, second := newCancelPingSession(), newCancelPingSession()
	firstStarted := make(chan struct{}, 1)
	first.open = func(int) (net.Conn, error) {
		firstStarted <- struct{}{}
		<-first.closed
		return nil, errors.New("session closed")
	}
	secondStarted := make(chan struct{}, 2)
	allowSecond := make(chan struct{})
	second.open = func(int) (net.Conn, error) {
		secondStarted <- struct{}{}
		<-allowSecond
		conn, peer := net.Pipe()
		_ = peer.Close()
		return conn, nil
	}
	replacePingSessionDialer(t, func(_ context.Context, proxyURL *url.URL, _ string, _ time.Duration) (proxySession, error) {
		if proxyURL.Hostname() == "first.example" {
			return first, nil
		}
		return second, nil
	})

	ctxFirst, cancelFirst := context.WithCancel(context.Background())
	firstDone := make(chan error, 1)
	go func() {
		_, err := TunnelMeter("token")(ctxFirst, Candidate{Addr: "first.example:443"})
		firstDone <- err
	}()
	<-firstStarted

	secondDone := make(chan error, 1)
	go func() {
		_, err := TunnelMeter("token")(context.Background(), Candidate{Addr: "second.example:443"})
		secondDone <- err
	}()
	<-secondStarted
	cancelFirst()
	if err := <-firstDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("first meter error = %v, want context.Canceled", err)
	}
	if second.closeCount.Load() != 0 {
		t.Fatal("canceling one ping closed the other ping's session")
	}
	close(allowSecond)
	select {
	case err := <-secondDone:
		if err != nil {
			t.Fatalf("second meter error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("unrelated ping did not finish")
	}
	if second.opens.Load() != pingAttempts || second.closeCount.Load() != 1 {
		t.Fatalf("second session opens=%d closes=%d", second.opens.Load(), second.closeCount.Load())
	}
}
