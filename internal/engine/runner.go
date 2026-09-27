package engine

import (
	"context"
	"errors"
	"iter"
	"net/netip"
	"slices"
	"sync"
	"time"

	"cfscan/internal/probe"
)

// sample is what one successful check measured.
type sample struct {
	connect time.Duration // TCP connect: one network round trip
	total   time.Duration // connect + TLS
	ttfb    time.Duration // trace only
	colo    string        // trace only
	proto   string        // trace only, e.g. "HTTP/2.0"
}

type outcome struct {
	ip         netip.Addr
	s          sample
	err        error
	start, end time.Time // of the last attempt
}

func (o outcome) ok() bool { return o.err == nil }

type checkFunc func(ctx context.Context, ip netip.Addr) (sample, error)

// batch describes one stage of probing.
type batch struct {
	name     string
	total    int
	targets  iter.Seq[netip.Addr]
	attempts int // tries per address when failures are the address's fault
	check    checkFunc
	sink     func(outcome) // called from the calling goroutine, in completion order
}

const (
	// maxRequeues bounds immediate retries of probes that failed while the
	// network was known to be degraded.
	maxRequeues = 4
	// maxPasses bounds re-runs of probes found, after the fact, to have
	// failed while the network was degraded. Together with maxRequeues it
	// keeps a flapping uplink from stalling a stage forever.
	maxPasses = 3
	// maxLocalRetries bounds retries after local socket exhaustion.
	maxLocalRetries = 5
)

// run executes a batch through the limiter and the health monitor and
// returns its statistics.
//
// A failure is only final once the monitor has had the chance to notice a
// network problem that overlapped it: failed probes are held as suspects
// until the end of the pass, the monitor is allowed to settle, and suspects
// that turn out to have failed during a degraded period are re-run in
// another pass. Probes aborted because ctx ended are dropped; failures
// still awaiting a verdict when ctx ends are counted as failures.
func (e *Engine) run(ctx context.Context, b batch) StageStat {
	st := StageStat{Name: b.name, Failures: map[string]int{}}
	start := time.Now()
	final := func(o outcome) {
		st.Probed++
		if o.ok() {
			st.OK++
		} else {
			st.Failures[probe.KindOf(o.err).String()]++
		}
		if b.sink != nil {
			b.sink(o)
		}
	}

	name, targets, n := b.name, b.targets, b.total
	for pass := 1; ; pass++ {
		e.obs.Stage(name, n)
		var suspects []suspect
		var last time.Time
		e.pass(ctx, b, targets, n, func(o outcome) {
			if o.err != nil && ctx.Err() != nil {
				return // aborted, not measured
			}
			e.obs.Advance(o.ok())
			if o.ok() || pass == maxPasses || definitive(o.err) {
				final(o)
				return
			}
			suspects = append(suspects, newSuspect(o))
			if o.end.After(last) {
				last = o.end
			}
		})
		if len(suspects) == 0 {
			break
		}
		if ctx.Err() != nil || e.mon.Settle(ctx, last) != nil {
			// Interrupted before a verdict: the probes did fail, so count
			// them as failures rather than dropping them from the stats.
			for _, sp := range suspects {
				final(sp.outcome())
			}
			break
		}
		var retry []netip.Addr
		for _, sp := range suspects {
			if e.mon.DegradedDuring(time.Unix(0, sp.start), time.Unix(0, sp.end)) {
				retry = append(retry, sp.ip)
			} else {
				final(sp.outcome())
			}
		}
		if len(retry) == 0 {
			break
		}
		e.obs.Logf("%-9s re-testing %d addresses that failed while the network was unhealthy", b.name, len(retry))
		name, targets, n = b.name+" retry", slices.Values(retry), len(retry)
	}

	st.Elapsed = time.Since(start)
	e.res.Stages = append(e.res.Stages, st)
	if st.Probed > 0 {
		e.obs.Logf("%s", st.summary())
	}
	return st
}

// suspect is a failed probe awaiting the health monitor's verdict, stored
// compactly: a full scan can hold a million of them at once.
type suspect struct {
	ip         netip.Addr
	start, end int64 // unix nanoseconds
	kind       probe.Kind
}

func newSuspect(o outcome) suspect {
	return suspect{ip: o.ip, start: o.start.UnixNano(), end: o.end.UnixNano(), kind: probe.KindOf(o.err)}
}

// outcome rebuilds the failure with a shared error of the same kind (sinks
// and statistics only look at the kind).
func (s suspect) outcome() outcome {
	return outcome{ip: s.ip, err: kindErrors[s.kind], start: time.Unix(0, s.start), end: time.Unix(0, s.end)}
}

var kindErrors = func() map[probe.Kind]error {
	m := map[probe.Kind]error{}
	for k := probe.KindOther; k <= probe.KindCanceled; k++ {
		m[k] = probe.NewError("probe", k, errors.New(k.String()))
	}
	return m
}()

// pass probes targets with a pool of workers, calling sink for each outcome
// from the calling goroutine.
func (e *Engine) pass(ctx context.Context, b batch, targets iter.Seq[netip.Addr], n int, sink func(outcome)) {
	workers := min(e.cfg.Concurrency, max(n, 1))
	jobs := make(chan netip.Addr)
	results := make(chan outcome, workers)

	go func() {
		defer close(jobs)
		for ip := range targets {
			select {
			case jobs <- ip:
			case <-ctx.Done():
				return
			}
		}
	}()
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				results <- e.probeOne(ctx, ip, b)
			}
		}()
	}
	go func() {
		wg.Wait()
		close(results)
	}()
	for o := range results {
		sink(o)
	}
}

// probeOne checks one address, retrying when the failure was not the
// address's fault: the network was degraded during the probe, or the local
// machine ran out of sockets.
func (e *Engine) probeOne(ctx context.Context, ip netip.Addr, b batch) outcome {
	attempts, requeues, local := 0, 0, 0
	for {
		if err := e.mon.WaitHealthy(ctx); err != nil {
			return outcome{ip: ip, err: err}
		}
		if err := e.lim.Acquire(ctx); err != nil {
			return outcome{ip: ip, err: err}
		}
		start := time.Now()
		s, err := b.check(ctx, ip)
		end := time.Now()
		e.lim.Release()

		if err == nil {
			return outcome{ip: ip, s: s, start: start, end: end}
		}
		if ctx.Err() != nil {
			return outcome{ip: ip, err: ctx.Err()}
		}
		if probe.KindOf(err) == probe.KindLocal && local < maxLocalRetries {
			local++
			e.localErrs.Add(1)
			e.aimd.Decrease()
			sleep(ctx, 50*time.Millisecond*time.Duration(local))
			continue
		}
		if e.mon.DegradedDuring(start, end) && requeues < maxRequeues {
			requeues++
			continue
		}
		attempts++
		if attempts >= max(b.attempts, 1) {
			return outcome{ip: ip, err: err, start: start, end: end}
		}
	}
}

// definitive reports whether a failure is an answer from the other side
// (refused, wrong certificate, bad HTTP response) rather than silence or
// interference. Such failures cannot be caused by our own link being down,
// so they need no second opinion from the health monitor.
func definitive(err error) bool {
	switch probe.KindOf(err) {
	case probe.KindRefused, probe.KindCert, probe.KindHTTP, probe.KindProtocol:
		return true
	}
	return false
}

func (e *Engine) handshakeCheck(ctx context.Context, ip netip.Addr) (sample, error) {
	ctx, cancel := context.WithTimeout(ctx, e.probeTimeout())
	defer cancel()
	hs, err := e.prober.Handshake(ctx, ip)
	return sample{connect: hs.Connect, total: hs.Total()}, err
}

func (e *Engine) traceCheck(ctx context.Context, ip netip.Addr) (sample, error) {
	ctx, cancel := context.WithTimeout(ctx, e.traceTimeout())
	defer cancel()
	t, err := e.prober.Trace(ctx, ip)
	s := sample{connect: t.Connect, total: t.Total(), ttfb: t.TTFB, colo: t.Colo, proto: t.Proto}
	if err != nil {
		return s, err
	}
	if e.cfg.RequireH2 && t.Proto != "HTTP/2.0" {
		return s, probe.Errorf(probe.OpTrace, probe.KindProtocol, "negotiated %s instead of HTTP/2", t.Proto)
	}
	return s, nil
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// errText shortens an error for display.
func errText(err error) string {
	if err == nil {
		return ""
	}
	var pe *probe.Error
	if errors.As(err, &pe) {
		msg := pe.Err.Error()
		if len(msg) > 90 {
			msg = msg[:87] + "..."
		}
		return pe.Kind.String() + ": " + msg
	}
	return err.Error()
}
