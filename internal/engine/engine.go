// Package engine runs a scan: it bootstraps network-health canaries, narrows
// the address space down through a funnel of increasingly expensive checks,
// and ranks the survivors with a thorough final evaluation.
//
//	bootstrap  find canaries, learn the network, calibrate timeouts
//	discovery  quick/smart: sweep /24s → confirm → deep-scan the best /24s
//	           full: probe every address → verify the fastest
//	           test: check the addresses the user supplied
//	finals     repeated rounds, connection hold, bandwidth, origin, score
package engine

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"cfscan/internal/canary"
	"cfscan/internal/config"
	"cfscan/internal/probe"
	"cfscan/internal/ranges"
	"cfscan/internal/stats"
	"cfscan/internal/throttle"
)

// Observer receives progress from a running scan. Calls come from the
// engine's goroutines and must not block for long.
type Observer interface {
	// Stage announces a new stage with the number of items it will process.
	Stage(name string, total int)
	// Advance reports one finished item.
	Advance(ok bool)
	// Status reports the current concurrency limit and network health.
	Status(concurrency int, healthy bool)
	// Logf reports a human-readable event.
	Logf(format string, args ...any)
}

type nopObserver struct{}

func (nopObserver) Stage(string, int)   {}
func (nopObserver) Advance(bool)        {}
func (nopObserver) Status(int, bool)    {}
func (nopObserver) Logf(string, ...any) {}

// Errors returned with a (possibly empty) Result.
var (
	// ErrNoCandidates means discovery found no address that passed the
	// Cloudflare checks.
	ErrNoCandidates = errors.New("no address passed the Cloudflare checks")
	// ErrNothingPassed means every finalist was rejected.
	ErrNothingPassed = errors.New("no address passed the final evaluation")
)

// Engine runs one scan. It is not reusable.
type Engine struct {
	cfg    config.Config
	space  *ranges.Space
	prober *probe.Prober
	obs    Observer
	rng    *rand.Rand

	lim  *throttle.Limiter
	aimd *throttle.AIMD
	mon  *canary.Monitor

	timeout    atomic.Int64 // adaptive handshake timeout, ns
	localErrs  atomic.Int64 // local socket errors since the last control tick
	hiccups    atomic.Int64
	congestion atomic.Int64
	notes      notes

	blocks      map[uint32]*blockStat
	seen        map[netip.Addr]*candidate
	speedRanked bool

	mu  sync.Mutex // guards res.Warnings
	res *Result
}

// New validates cfg and returns an engine scanning space (used for canaries
// in test mode) with prober. obs may be nil.
func New(cfg config.Config, space *ranges.Space, prober *probe.Prober, obs Observer) (*Engine, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if space == nil || prober == nil {
		return nil, errors.New("engine: space and prober are required")
	}
	if obs == nil {
		obs = nopObserver{}
	}
	if cfg.Seed == 0 {
		cfg.Seed = rand.Uint64() | 1
	}
	e := &Engine{
		cfg:    cfg,
		space:  space,
		prober: prober,
		obs:    obs,
		rng:    rand.New(rand.NewPCG(cfg.Seed, cfg.Seed^0x9e3779b97f4a7c15)),
		seen:   map[netip.Addr]*candidate{},
	}
	start := min(max(cfg.Concurrency/4, cfg.MinConcurrency), cfg.Concurrency)
	e.lim = throttle.NewLimiter(start)
	e.aimd = throttle.NewAIMD(e.lim, cfg.MinConcurrency, cfg.Concurrency, max(cfg.Concurrency/16, 2), 2*time.Second)
	e.mon = canary.New(canary.Config{}, nil, nil) // always healthy until bootstrap
	e.timeout.Store(int64(cfg.Timeout))
	return e, nil
}

// Scan runs discovery in the configured mode followed by the finals. When ctx
// is canceled the scan stops early and returns what it has, with
// Result.Partial set.
func (e *Engine) Scan(ctx context.Context) (*Result, error) {
	if e.cfg.Mode == config.Test {
		return nil, errors.New("engine: use Test for test mode")
	}
	return e.execute(ctx, func(ctx context.Context) []*candidate {
		if e.cfg.Mode == config.Full {
			return e.exhaustive(ctx)
		}
		return e.discover(ctx)
	})
}

// Test evaluates the given addresses: handshake, trace, then the finals.
func (e *Engine) Test(ctx context.Context, ips []netip.Addr) (*Result, error) {
	if len(ips) == 0 {
		return nil, errors.New("engine: no addresses to test")
	}
	return e.execute(ctx, func(ctx context.Context) []*candidate { return e.screen(ctx, ips) })
}

func (e *Engine) execute(ctx context.Context, find func(context.Context) []*candidate) (*Result, error) {
	e.res = &Result{Mode: e.cfg.Mode, SNI: e.cfg.SNI, Seed: e.cfg.Seed, Started: time.Now()}
	bg, stop := context.WithCancel(context.Background())
	defer stop()

	if err := e.bootstrap(ctx, bg); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	go e.control(bg)

	cands := find(ctx)
	if ctx.Err() != nil {
		e.res.Partial = true
		if len(cands) == 0 {
			cands = e.bestSeen(e.cfg.Finalists)
		}
		return e.finish(e.provisional(cands)), nil
	}
	if len(cands) == 0 {
		return e.finish(nil), ErrNoCandidates
	}
	fins := e.finals(ctx, cands)
	e.res.Partial = ctx.Err() != nil
	res := e.finish(fins)
	if len(res.Best) == 0 && !res.Partial {
		return res, ErrNothingPassed
	}
	return res, nil
}

// control grows concurrency while the network is healthy and the limiter is
// saturated, and reports status.
func (e *Engine) control(ctx context.Context) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		healthy := e.mon.Healthy()
		local := e.localErrs.Swap(0)
		if healthy && local == 0 && e.lim.InUse()*4 >= e.lim.Limit()*3 {
			e.aimd.Increase()
		}
		e.obs.Status(e.lim.Limit(), healthy)
	}
}

func (e *Engine) probeTimeout() time.Duration { return time.Duration(e.timeout.Load()) }

// traceTimeout bounds a trace: a handshake plus one request.
func (e *Engine) traceTimeout() time.Duration { return 2 * e.probeTimeout() }

// adaptTimeout fits the handshake timeout to observed handshake times: twice
// the 95th percentile plus a margin, within configured bounds. Tight timeouts
// make later stages fast; the margin keeps slow-but-working addresses.
func (e *Engine) adaptTimeout(totals []time.Duration) {
	if len(totals) < 20 {
		return
	}
	e.fitTimeout(totals, 2)
}

// fitTimeout sets the handshake timeout to factor × the 95th percentile of
// samples plus a margin, within the configured bounds.
func (e *Engine) fitTimeout(samples []time.Duration, factor int) {
	if len(samples) == 0 {
		return
	}
	p95 := stats.Percentile(samples, 0.95)
	t := min(max(time.Duration(factor)*p95+250*time.Millisecond, e.cfg.MinTimeout), e.cfg.Timeout)
	old := time.Duration(e.timeout.Swap(int64(t)))
	if old != t {
		e.obs.Logf("probe timeout set to %s (95%% of handshakes finish within %s)", round(t), round(p95))
	}
}

func (e *Engine) warnf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	e.mu.Lock()
	e.res.Warnings = append(e.res.Warnings, msg)
	e.mu.Unlock()
	e.obs.Logf("warning: %s", msg)
}

// notes rate-limits repetitive log lines: at most one per key every
// noteEvery, with a count of the ones suppressed in between.
type notes struct {
	mu   sync.Mutex
	last map[string]time.Time
	skip map[string]int
}

const noteEvery = 15 * time.Second

func (n *notes) logf(obs Observer, key, format string, args ...any) {
	n.mu.Lock()
	if n.last == nil {
		n.last, n.skip = map[string]time.Time{}, map[string]int{}
	}
	now := time.Now()
	if now.Sub(n.last[key]) < noteEvery {
		n.skip[key]++
		n.mu.Unlock()
		return
	}
	skipped := n.skip[key]
	n.last[key], n.skip[key] = now, 0
	n.mu.Unlock()
	msg := fmt.Sprintf(format, args...)
	if skipped > 0 {
		msg += fmt.Sprintf(" (+%d more since the last note)", skipped)
	}
	obs.Logf("%s", msg)
}

// candidate is an address that passed at least a handshake.
type candidate struct {
	ip       netip.Addr
	rtt      time.Duration // best observed TCP connect time
	colo     string
	verified bool // passed a trace
}

// remember adds a successful sample to the candidate pool.
func (e *Engine) remember(ip netip.Addr, s sample, verified bool) {
	c := e.seen[ip]
	if c == nil {
		c = &candidate{ip: ip, rtt: s.connect}
		e.seen[ip] = c
	}
	c.rtt = min(c.rtt, s.connect)
	if s.colo != "" {
		c.colo = s.colo
	}
	c.verified = c.verified || verified
}

// verified returns every verified candidate, ranked.
func (e *Engine) verified() []*candidate {
	var out []*candidate
	for _, c := range e.seen {
		if c.verified {
			out = append(out, c)
		}
	}
	e.rank(out)
	return out
}

// bestSeen returns up to n candidates, verified or not, ranked.
func (e *Engine) bestSeen(n int) []*candidate {
	out := make([]*candidate, 0, len(e.seen))
	for _, c := range e.seen {
		out = append(out, c)
	}
	e.rank(out)
	return out[:min(n, len(out))]
}

// rank orders candidates by connect time, nudging addresses served by a
// non-preferred colo back by 25%, with the address as a tie-breaker so the
// order is deterministic.
func (e *Engine) rank(cs []*candidate) {
	key := func(c *candidate) time.Duration {
		if c.colo != "" && !e.preferred(c.colo) {
			return c.rtt + c.rtt/4
		}
		return c.rtt
	}
	slices.SortFunc(cs, func(a, b *candidate) int {
		if ka, kb := key(a), key(b); ka != kb {
			if ka < kb {
				return -1
			}
			return 1
		}
		return a.ip.Compare(b.ip)
	})
}

func (e *Engine) preferred(colo string) bool {
	for _, p := range e.cfg.PreferColos {
		if p == colo {
			return true
		}
	}
	return false
}

func round(d time.Duration) time.Duration {
	switch {
	case d >= 10*time.Second:
		return d.Round(time.Second)
	case d >= time.Second:
		return d.Round(100 * time.Millisecond)
	case d >= 10*time.Millisecond:
		return d.Round(time.Millisecond)
	}
	return d.Round(100 * time.Microsecond)
}

// parallel runs fn(0..n-1) with at most workers at a time, stopping early
// (without starting new work) when ctx is done.
func parallel(ctx context.Context, n, workers int, fn func(i int)) {
	sem := make(chan struct{}, max(workers, 1))
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			fn(i)
		}()
	}
	wg.Wait()
}
