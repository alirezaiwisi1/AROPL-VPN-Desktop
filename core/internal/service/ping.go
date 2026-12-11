package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/serverlist"
)

const (
	// pingReuseAge is how long a measurement is reused when the "fastest"
	// location is chosen at an engine start.
	pingReuseAge = 30 * time.Minute
)

// errPingWarpOnly: through WARP alone no location is used, so none is
// measured (its pass is a placeholder, and the test would only cross WARP).
var errPingWarpOnly = errors.New("through WARP alone no location of Mozilla's is used, so none is measured")

// errPingNeedsProxy reports a latency measurement without a running proxy.
var errPingNeedsProxy = errors.New("start the proxy first: latency is measured through the tunnel with the active account's proxy pass")

// PingProgress follows a measurement while it runs (the streamed
// POST /api/locations/ping). The zero value follows nothing.
type PingProgress struct {
	// Start names the locations about to be measured, in the order they
	// are taken; the others keep their last figure.
	Start func(codes []string)
	// Update hears each location as its result comes.
	Update func(proxy.LocationPing)
}

// PingAll measures the current server list through the running proxy's
// pass and keeps the result for the dashboard and the terminal screen.
// codes limits the measurement to those country codes; empty measures
// every location. Without a running proxy (the phone app turned it off)
// it measures with a pass of its own (offPass).
//
// fresh measures every location, as a person asking for it expects; without
// it a location that was slow lately keeps its last figure (slowPingSkip).
func (d *Daemon) PingAll(ctx context.Context, codes []string, fresh bool, progress PingProgress) ([]proxy.LocationPing, time.Time, error) {
	if err := ctx.Err(); err != nil {
		return nil, time.Time{}, err
	}
	if warpOnly(d.config().Network) {
		return nil, time.Time{}, errPingWarpOnly
	}
	engine := d.currentEngine()
	if engine == nil {
		token, err := d.offPass(ctx)
		if err != nil {
			return nil, time.Time{}, err
		}
		results, at := d.measureLocations(ctx, token, codes, fresh, progress)
		if err := ctx.Err(); err != nil {
			return nil, at, err
		}
		return results, at, nil
	}
	// A real-delay test wakes a sleeping proxy and keeps it awake.
	controller, release, err := d.useController(engine, wakeForPing)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer release()
	if err := ctx.Err(); err != nil {
		return nil, time.Time{}, err
	}
	token := controller.CurrentToken()
	if token == "" {
		return nil, time.Time{}, errPingNeedsProxy
	}
	results, at := d.measureLocations(ctx, token, codes, fresh, progress)
	if err := ctx.Err(); err != nil {
		return nil, at, err
	}
	return results, at, nil
}

// offPassMargin is how long before its expiry a kept pass is replaced.
const offPassMargin = 2 * time.Minute

// offPass returns a pass for measurements while the proxy is off: the kept
// one while it is valid, else a new one from the account pool.
func (d *Daemon) offPass(ctx context.Context) (string, error) {
	if !lockPing(ctx, &d.pingMu) {
		return "", ctx.Err()
	}
	defer d.pingMu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if p := d.pingPass; p != nil && time.Until(p.ExpiresAt()) > offPassMargin {
		return p.RawToken, nil
	}
	if d.mgr.Len() == 0 {
		return "", errNoAccounts
	}
	ctx, cancel := context.WithTimeout(ctx, proxy.PassRenewTimeout)
	defer cancel()
	_, pass, err := d.pool.AcquirePass(ctx, d.config().Network.GuardianEndpoint)
	if err != nil {
		return "", err
	}
	d.pingPass = pass
	return pass.RawToken, nil
}

// lockPing waits briefly between TryLock attempts so request cancellation
// does not leave a ping queued behind another full measurement.
func lockPing(ctx context.Context, mu *sync.Mutex) bool {
	if ctx.Err() != nil {
		return false
	}
	if mu.TryLock() {
		return true
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return false
		}
		if mu.TryLock() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}

// pingLocations measures targets through the tunnel with token and reports
// each to update (may be nil); a test measures without a tunnel.
var pingLocations = func(ctx context.Context, targets []proxy.Candidate, token string, update func(proxy.LocationPing)) []proxy.LocationPing {
	return proxy.PingLocations(ctx, targets, proxy.PingRun{Meter: proxy.TunnelMeter(token), OnUpdate: update})
}

const (
	// A location whose delay came out above slowPingMS, or that did not
	// answer, is left out of the measurements for slowPingSkip. It is no
	// candidate for the fastest, and testing it again costs the most time,
	// waiting for its timeout. Its last figure stays on the list. The skip
	// is short and belongs to one network: on another one, all are tested.
	slowPingMS   = 210
	slowPingSkip = 10 * time.Minute
)

// pingNetworkKey includes Android's reported change counter, where route
// identities cannot be read.
func (d *Daemon) pingNetworkKey() string {
	way, known := networkNow()
	return strconv.FormatUint(d.networkChanges.Load(), 10) + "|" + strconv.FormatBool(known) + "|" + way + "|" + strconv.FormatBool(warpActive.Load())
}

// measureLocations measures the given locations (all when codes is
// empty) and merges the results into the kept measurement, so testing one
// tab keeps the other locations' earlier values. The locations that
// answered fastest last time are taken first, so a list that shows results
// as they come fills from the top.
func (d *Daemon) measureLocations(ctx context.Context, token string, codes []string, fresh bool, progress PingProgress) ([]proxy.LocationPing, time.Time) {
	if !lockPing(ctx, &d.pingMu) {
		return nil, time.Time{}
	}
	defer d.pingMu.Unlock()
	if ctx.Err() != nil {
		return nil, time.Time{}
	}
	return d.measureLocationsLocked(ctx, token, codes, fresh, progress)
}

// measureLocationsLocked requires pingMu. Automatic selection uses it to
// recheck the cache after waiting for another ping request to finish.
func (d *Daemon) measureLocationsLocked(ctx context.Context, token string, codes []string, fresh bool, progress PingProgress) ([]proxy.LocationPing, time.Time) {
	if ctx.Err() != nil {
		return nil, time.Time{}
	}
	d.mu.Lock()
	countries := d.countries
	d.mu.Unlock()
	if len(countries) == 0 {
		countries = d.refreshLocations(d.config())
	}
	targets := proxy.FilterTargets(proxy.PingTargets(countries), codes)
	if len(targets) == 0 {
		d.mu.Lock()
		at := d.pingedAt
		d.mu.Unlock()
		return nil, at
	}
	now := time.Now()
	// The skips belong to one way out: another network, or WARP starting
	// or stopping to carry the connections, tests every location again.
	way := d.pingNetworkKey()
	if way != d.pingSkipNetwork {
		d.pingSkip, d.pingSkipNetwork = nil, way
	}
	measure := make([]proxy.Candidate, 0, len(targets))
	for _, target := range targets {
		if until, ok := d.pingSkip[strings.ToUpper(target.CountryCode)]; !fresh && ok && now.Before(until) {
			continue
		}
		measure = append(measure, target)
	}
	d.mu.Lock()
	lastMS := make(map[string]int64, len(d.pings))
	for _, p := range d.pings {
		if p.OK() {
			lastMS[strings.ToUpper(p.Code)] = p.PingMS
		}
	}
	d.mu.Unlock()
	sort.SliceStable(measure, func(i, j int) bool {
		a, aok := lastMS[strings.ToUpper(measure[i].CountryCode)]
		b, bok := lastMS[strings.ToUpper(measure[j].CountryCode)]
		if aok != bok {
			return aok
		}
		return aok && a < b
	})
	logx.Debug("testing the real delay through the tunnel locations=%d skipped_slow=%d target=%s", len(measure), len(targets)-len(measure), proxy.PingTarget)
	if progress.Start != nil {
		order := make([]string, len(measure))
		for i, target := range measure {
			order[i] = strings.ToUpper(target.CountryCode)
		}
		progress.Start(order)
	}
	results := pingLocations(ctx, measure, token, progress.Update)
	now = time.Now()
	if ctx.Err() != nil {
		return nil, now
	}
	// None answered: the network does not let the measurement through (a
	// filtered one, before WARP), which says nothing of the locations; they
	// are all tested again next time.
	noneAnswered := !slices.ContainsFunc(results, proxy.LocationPing.OK)
	for _, r := range results {
		if noneAnswered {
			break
		}
		if !r.MeasurementComplete() {
			continue
		}
		code := strings.ToUpper(r.Code)
		if !r.OK() || r.PingMS > slowPingMS {
			if d.pingSkip == nil {
				d.pingSkip = make(map[string]time.Time)
			}
			d.pingSkip[code] = now.Add(slowPingSkip)
		} else {
			delete(d.pingSkip, code)
		}
	}
	d.mu.Lock()
	merged := proxy.MergePings(d.pings, results)
	at := d.pingedAt
	if len(measure) > 0 {
		d.pings, d.pingedAt = merged, now
		at = now
	}
	d.mu.Unlock()
	if len(measure) < len(targets) {
		// The answer covers every location asked for: the skipped ones with
		// their last figure, so the list does not lose them.
		asked := make(map[string]bool, len(targets))
		for _, target := range targets {
			asked[strings.ToUpper(target.CountryCode)] = true
		}
		measured := make(map[string]bool, len(results))
		for _, r := range results {
			measured[strings.ToUpper(r.Code)] = true
		}
		results = results[:0:0]
		for _, p := range merged {
			code := strings.ToUpper(p.Code)
			if asked[code] {
				p.Cached = !measured[code]
				results = append(results, p)
			}
		}
	}
	if len(codes) == 0 && len(measure) > 0 && !slices.ContainsFunc(results, func(p proxy.LocationPing) bool { return !p.MeasurementComplete() }) {
		d.mu.Lock()
		d.fastestPings = append([]proxy.LocationPing(nil), results...)
		d.fastestPingsAt = now
		d.fastestNetwork = way
		d.fastestPassKey = sha256.Sum256([]byte(token))
		d.mu.Unlock()
	}
	reachable := 0
	for _, r := range results {
		if r.OK() && !r.Cached && r.MeasurementComplete() {
			reachable++
		}
	}
	if best, ok := proxy.FastestLocation(results); ok {
		logx.Info("location latency measured locations=%d reachable=%d fastest=%s ping_ms=%d", len(results), reachable, best.Code, best.PingMS)
	} else {
		logx.Warn("location latency measured; no complete eligible result locations=%d", len(results))
	}
	return results, at
}

// lastPings returns the most recent measurement, if any.
func (d *Daemon) lastPings() ([]proxy.LocationPing, time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]proxy.LocationPing(nil), d.pings...), d.pingedAt
}

// resolveFastestCountry returns the country code to use for
// proxy.country = "fastest": from a recent measurement, or measured now
// with token. It returns "" (the recommended location) when nothing could
// be measured.
func (d *Daemon) resolveFastestCountry(ctx context.Context, token string) string {
	if !lockPing(ctx, &d.pingMu) {
		return ""
	}
	defer d.pingMu.Unlock()
	d.mu.Lock()
	results := append([]proxy.LocationPing(nil), d.fastestPings...)
	at, network := d.fastestPingsAt, d.fastestNetwork
	passKey := d.fastestPassKey
	countries := d.countries
	d.mu.Unlock()
	currentNetwork := d.pingNetworkKey()
	if at.IsZero() || time.Since(at) > pingReuseAge || network != currentNetwork || passKey != sha256.Sum256([]byte(token)) || !pingSnapshotMatchesTargets(results, countries) {
		measurementNetwork := currentNetwork
		results, _ = d.measureLocationsLocked(ctx, token, nil, false, PingProgress{})
		if d.pingNetworkKey() != measurementNetwork {
			return ""
		}
	}
	if d.pingNetworkKey() != currentNetwork {
		return ""
	}
	best, ok := proxy.FastestLocation(results)
	if !ok {
		logx.Warn("no location answered the latency check; using the recommended location")
		return ""
	}
	logx.Info("fastest location selected country_code=%s ping_ms=%d", best.Code, best.PingMS)
	return best.Code
}

func pingSnapshotMatchesTargets(results []proxy.LocationPing, countries []serverlist.Country) bool {
	targets := proxy.PingTargets(countries)
	if len(results) != len(targets) {
		return false
	}
	byCode := make(map[string]proxy.LocationPing, len(results))
	for _, result := range results {
		byCode[strings.ToUpper(result.Code)] = result
	}
	for _, target := range targets {
		result, ok := byCode[strings.ToUpper(target.CountryCode)]
		if !ok || result.Server != target.Addr {
			return false
		}
	}
	return true
}
