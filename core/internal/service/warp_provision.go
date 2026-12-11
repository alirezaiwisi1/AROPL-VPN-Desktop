package service

import (
	"context"
	"net/url"
	"sync"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// The WARP engine may be readied ahead of time, while Mozilla works, when
// the build's profile does it (evasion.Prepare): the engine needs an
// identity before its first tunnel, and the profile says how it is got;
// it is offered the engine's registration and the proxy's own port.

// warpProvisionTimeout bounds one preparation.
const warpProvisionTimeout = 2 * time.Minute

// warpProvisionRetry is how long a preparation that failed waits before
// the next one.
const warpProvisionRetry = time.Hour

// warpProvision is the preparation ahead of time: one at a time, and none
// while the engine runs.
type warpProvision struct {
	// running is held while a preparation runs.
	running sync.Mutex
	mu      sync.Mutex
	cancel  context.CancelFunc
	last    time.Time
}

// provisionWarp readies the WARP engine through the profile, unless it
// does not, there is an identity already, WARP is not allowed, the engine
// runs, or a preparation ran within warpProvisionRetry. It runs after a
// connection test through Mozilla passed.
func (d *Daemon) provisionWarp() {
	n := d.config().Network
	if !evasion.Prepares() || (!warpWanted(n) && !warpOnly(n)) {
		return
	}
	if warp.HasIdentity(warpDir()) || warp.Default.Address() != "" {
		return
	}
	p := &d.warpProvision
	if !p.running.TryLock() {
		return
	}
	defer p.running.Unlock()
	p.mu.Lock()
	if time.Since(p.last) < warpProvisionRetry {
		p.mu.Unlock()
		return
	}
	p.last = time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), warpProvisionTimeout)
	p.cancel = cancel
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.cancel = nil
		p.mu.Unlock()
		cancel()
	}()

	register := func(ctx context.Context, upstream string) error {
		return warp.Register(ctx, warpDir(), upstream)
	}
	how, err := evasion.Prepare(ctx, register, d.proxyURL())
	switch {
	case err == nil:
		logx.Info("WARP: identity registered ahead of time %s", how)
	case ctx.Err() == context.Canceled:
		// WARP started meanwhile, and registers by itself.
	default:
		logx.Warn("WARP: registering ahead of time failed; trying again in %s err=%s", warpProvisionRetry, logx.Err(err))
	}
}

// stopWarpProvision ends a preparation ahead of time and waits for it, so
// the engine does not register beside it.
func (d *Daemon) stopWarpProvision() {
	p := &d.warpProvision
	p.mu.Lock()
	if p.cancel != nil {
		p.cancel()
	}
	p.mu.Unlock()
	p.running.Lock()
	p.running.Unlock() // only waited for the registration to end
}

// proxyURL is the proxy's own SOCKS5 port as a socks5:// URL with its
// login; "" while it does not listen.
func (d *Daemon) proxyURL() string {
	addr, user, password := d.ProxyEndpoint()
	if addr == "" || d.currentEngine() == nil {
		return ""
	}
	u := url.URL{Scheme: "socks5", Host: addr}
	if user != "" {
		u.User = url.UserPassword(user, password)
	}
	return u.String()
}
