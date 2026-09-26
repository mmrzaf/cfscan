// Package canary watches the health of the scanner's own network path.
//
// While scanning, a handful of known-good edge addresses (canaries) are
// re-probed every few seconds. If the canaries start failing or slow down
// sharply, the problem is the uplink (a dropout, throttling, or the ISP
// reacting to the scan), not the addresses being scanned. The engine then
// pauses, backs off, and re-tests every probe that failed while the network
// was unhealthy, instead of wrongly marking those addresses as dead.
//
// A plain error rate cannot make this distinction during a sweep, because
// most of the address space fails anyway.
package canary

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"cfscan/internal/stats"
)

// Check probes one canary and returns its latency.
type Check func(ctx context.Context, ip netip.Addr) (time.Duration, error)

// Candidate is a known-good address and its latency when it was found.
type Candidate struct {
	IP  netip.Addr
	RTT time.Duration
}

// Config tunes a Monitor. Zero values select the defaults.
type Config struct {
	Size       int           // active canaries (default 3)
	Interval   time.Duration // time between checks (default 2s)
	Timeout    time.Duration // per-check timeout (default 3s)
	Slowdown   float64       // degraded when median latency exceeds baseline × Slowdown (default 3)
	SlowMargin time.Duration // ...and exceeds baseline + SlowMargin (default 150ms)
	Recover    int           // consecutive good checks needed to recover (default 2)
	Strikes    int           // lone failures before a canary is replaced (default 3)
}

func (c Config) withDefaults() Config {
	if c.Size <= 0 {
		c.Size = 3
	}
	if c.Interval <= 0 {
		c.Interval = 2 * time.Second
	}
	if c.Timeout <= 0 {
		c.Timeout = 3 * time.Second
	}
	if c.Slowdown <= 1 {
		c.Slowdown = 3
	}
	if c.SlowMargin <= 0 {
		c.SlowMargin = 150 * time.Millisecond
	}
	if c.Recover <= 0 {
		c.Recover = 2
	}
	if c.Strikes <= 0 {
		c.Strikes = 3
	}
	return c
}

// Monitor tracks network health. The zero value is not usable; use New.
type Monitor struct {
	cfg     Config
	check   Check
	timeout func() time.Duration
	now     func() time.Time

	mu       sync.Mutex
	active   []*member
	spare    []Candidate
	baseline time.Duration
	healthy  bool
	good     int // consecutive good checks while degraded
	lastGood time.Time
	windows  []window
	ready    chan struct{} // closed while healthy
	paused   bool
	onChange func(healthy bool)
}

type member struct {
	Candidate
	strikes int
}

type window struct{ from, to time.Time }

// New returns a monitor using the fastest cands as canaries and the rest as
// spares. cands should be sorted by latency. With no candidates the monitor
// is permanently healthy.
func New(cfg Config, check Check, cands []Candidate) *Monitor {
	cfg = cfg.withDefaults()
	m := &Monitor{cfg: cfg, check: check, now: time.Now, healthy: true, ready: make(chan struct{})}
	close(m.ready)
	m.timeout = func() time.Duration { return m.cfg.Timeout }
	n := min(cfg.Size, len(cands))
	var rtts []time.Duration
	for _, c := range cands[:n] {
		m.active = append(m.active, &member{Candidate: c})
		rtts = append(rtts, c.RTT)
	}
	m.spare = append(m.spare, cands[n:]...)
	m.baseline = stats.Median(rtts)
	m.lastGood = m.now()
	return m
}

// SetTimeout makes the monitor read its per-check timeout from f, so it can
// follow the engine's adaptive timeout.
func (m *Monitor) SetTimeout(f func() time.Duration) { m.timeout = f }

// OnChange registers f to be called (outside the monitor's lock) whenever the
// health state flips.
func (m *Monitor) OnChange(f func(healthy bool)) {
	m.mu.Lock()
	m.onChange = f
	m.mu.Unlock()
}

// Run checks the canaries every Interval until ctx is done.
func (m *Monitor) Run(ctx context.Context) {
	t := time.NewTicker(m.cfg.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.mu.Lock()
		paused := m.paused
		m.mu.Unlock()
		if !paused {
			m.Tick(ctx)
		}
	}
}

// Pause suspends checking, e.g. while a bandwidth test saturates the link and
// would make the canaries look slow.
func (m *Monitor) Pause() { m.mu.Lock(); m.paused = true; m.mu.Unlock() }

// Resume undoes Pause.
func (m *Monitor) Resume() { m.mu.Lock(); m.paused = false; m.mu.Unlock() }

// Healthy reports whether the network currently looks healthy.
func (m *Monitor) Healthy() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.healthy
}

// WaitHealthy blocks until the network is healthy or ctx is done.
func (m *Monitor) WaitHealthy(ctx context.Context) error {
	m.mu.Lock()
	ch := m.ready
	m.mu.Unlock()
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// DegradedDuring reports whether the network was unhealthy at any time in
// [from, to]. Degraded periods start at the last good check before the
// problem was noticed, so probes that failed just before detection are
// covered too.
func (m *Monitor) DegradedDuring(from, to time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, w := range m.windows {
		if w.from.After(to) {
			continue
		}
		if w.to.IsZero() || !w.to.Before(from) {
			return true
		}
	}
	return false
}

// Canaries returns the active canary addresses.
func (m *Monitor) Canaries() []netip.Addr {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]netip.Addr, len(m.active))
	for i, a := range m.active {
		out[i] = a.IP
	}
	return out
}

// Baseline returns the reference latency the canaries are judged against.
func (m *Monitor) Baseline() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.baseline
}

type result struct {
	rtt time.Duration
	ok  bool
}

// Tick performs one round of canary checks and updates the health state.
func (m *Monitor) Tick(ctx context.Context) {
	start := m.now()
	m.mu.Lock()
	active := make([]*member, len(m.active))
	copy(active, m.active)
	baseline := m.baseline
	m.mu.Unlock()
	if len(active) == 0 {
		return
	}

	res := m.probe(ctx, addrs(active))
	if ctx.Err() != nil {
		return
	}
	good := judge(res, baseline, m.cfg)

	var rescued []Candidate // spares that proved the network fine
	if !good {
		spares := m.takeSpares(len(active))
		if len(spares) > 0 {
			sres := m.probe(ctx, spareAddrs(spares))
			if ctx.Err() != nil {
				return
			}
			if judge(sres, baseline, m.cfg) {
				// The canaries are the problem, not the network. Spares
				// that answered replace them; spares that did not are
				// dropped.
				good = true
				for i, r := range sres {
					if r.ok {
						rescued = append(rescued, Candidate{IP: spares[i].IP, RTT: r.rtt})
					}
				}
			} else {
				// The network really is in trouble; the spares' failures
				// say nothing about them.
				m.returnSpares(spares)
			}
		}
	}

	m.mu.Lock()
	var notify func(bool)
	var state bool
	if good {
		leftover := m.updateMembers(res, rescued)
		m.spare = append(leftover, m.spare...)
		m.lastGood = start
		if m.healthy {
			if med := stats.Median(okRTTs(res)); med > 0 {
				m.baseline = (m.baseline*4 + med) / 5
			}
		} else {
			m.good++
			if m.good >= m.cfg.Recover {
				m.healthy = true
				m.windows[len(m.windows)-1].to = start
				close(m.ready)
				notify, state = m.onChange, true
			}
		}
	} else {
		m.good = 0
		if m.healthy {
			m.healthy = false
			m.windows = append(m.windows, window{from: m.lastGood})
			m.ready = make(chan struct{})
			notify, state = m.onChange, false
		}
	}
	m.prune(start)
	m.mu.Unlock()

	if notify != nil {
		notify(state)
	}
}

// updateMembers counts strikes for canaries that failed while the network was
// fine and replaces those that keep failing, preferring freshly rescued
// spares. It returns the rescued spares it did not use. Must hold m.mu.
func (m *Monitor) updateMembers(res []result, rescued []Candidate) []Candidate {
	for i, r := range res {
		if i >= len(m.active) {
			break
		}
		mb := m.active[i]
		if r.ok {
			mb.strikes = 0
			continue
		}
		mb.strikes++
		if len(rescued) > 0 {
			// Replace immediately with a spare that just proved itself.
			m.active[i] = &member{Candidate: rescued[0]}
			rescued = rescued[1:]
			continue
		}
		if mb.strikes >= m.cfg.Strikes && len(m.spare) > 0 {
			m.active[i] = &member{Candidate: m.spare[0]}
			m.spare = m.spare[1:]
		}
	}
	return rescued
}

func (m *Monitor) takeSpares(n int) []Candidate {
	m.mu.Lock()
	defer m.mu.Unlock()
	n = min(n, len(m.spare))
	out := make([]Candidate, n)
	copy(out, m.spare[:n])
	m.spare = m.spare[n:]
	return out
}

// returnSpares puts spares back at the front of the queue.
func (m *Monitor) returnSpares(spares []Candidate) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.spare = append(spares, m.spare...)
}

func (m *Monitor) probe(ctx context.Context, ips []netip.Addr) []result {
	res := make([]result, len(ips))
	var wg sync.WaitGroup
	for i, ip := range ips {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, m.timeout())
			defer cancel()
			rtt, err := m.check(cctx, ip)
			res[i] = result{rtt: rtt, ok: err == nil}
		}()
	}
	wg.Wait()
	return res
}

func (m *Monitor) prune(now time.Time) {
	const keep = 10 * time.Minute
	i := 0
	for i < len(m.windows) && !m.windows[i].to.IsZero() && now.Sub(m.windows[i].to) > keep {
		i++
	}
	m.windows = m.windows[i:]
}

// judge decides whether a round of checks looks like a healthy network: a
// majority answered, and not dramatically slower than usual.
func judge(res []result, baseline time.Duration, cfg Config) bool {
	rtts := okRTTs(res)
	if len(rtts)*2 < len(res) || len(rtts) == 0 {
		return false
	}
	if baseline <= 0 {
		return true
	}
	limit := max(time.Duration(float64(baseline)*cfg.Slowdown), baseline+cfg.SlowMargin)
	return stats.Median(rtts) <= limit
}

func okRTTs(res []result) []time.Duration {
	var out []time.Duration
	for _, r := range res {
		if r.ok {
			out = append(out, r.rtt)
		}
	}
	return out
}

func addrs(ms []*member) []netip.Addr {
	out := make([]netip.Addr, len(ms))
	for i, m := range ms {
		out[i] = m.IP
	}
	return out
}

func spareAddrs(cs []Candidate) []netip.Addr {
	out := make([]netip.Addr, len(cs))
	for i, c := range cs {
		out[i] = c.IP
	}
	return out
}
