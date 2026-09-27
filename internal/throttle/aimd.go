package throttle

import (
	"sync"
	"time"
)

// AIMD adjusts a Limiter with additive increase / multiplicative decrease,
// the same control law TCP uses for congestion. Scanning grows while the
// network stays healthy and backs off the moment it does not. That protects
// results from self-inflicted packet loss and latency, and keeps the ISP
// from flagging the scan.
//
// Like TCP's slow-start threshold, the controller remembers the limit at
// which the last trouble started (the ceiling). Below three quarters of the
// ceiling it grows by full steps; near and above it, by one slot at a time,
// so it settles just under what the link tolerates instead of repeatedly
// overshooting and being cut in half.
type AIMD struct {
	lim      *Limiter
	min, max int
	step     int
	cooldown time.Duration
	now      func() time.Time

	mu      sync.Mutex
	lastCut time.Time
	ceiling int // limit at the last backoff; 0 before the first
	cuts    int
}

// NewAIMD controls lim between lo and hi, growing by step per Increase far
// below the ceiling. After a backoff, further backoffs and increases are
// ignored for cooldown so one incident is not punished repeatedly.
func NewAIMD(lim *Limiter, lo, hi, step int, cooldown time.Duration) *AIMD {
	lo = max(lo, 1)
	hi = max(hi, lo)
	return &AIMD{lim: lim, min: lo, max: hi, step: max(step, 1), cooldown: cooldown, now: time.Now}
}

// Increase grows the limit by one step (or one slot near the ceiling), up to
// the maximum.
func (a *AIMD) Increase() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	cur := a.lim.Limit()
	if !a.lastCut.IsZero() && a.now().Sub(a.lastCut) < a.cooldown {
		return cur
	}
	step := a.step
	if a.ceiling > 0 && cur >= a.ceiling*3/4 {
		step = 1
	}
	n := min(cur+step, a.max)
	if n != cur {
		a.lim.SetLimit(n)
	}
	return n
}

// Decrease halves the limit: the response to failure. It reports the new
// limit and whether it changed (false while cooling down).
func (a *AIMD) Decrease() (int, bool) { return a.Backoff(0.5) }

// Backoff multiplies the limit by factor (0 < factor < 1), down to the
// minimum, and remembers the current limit as the ceiling.
func (a *AIMD) Backoff(factor float64) (int, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	cur := a.lim.Limit()
	now := a.now()
	if !a.lastCut.IsZero() && now.Sub(a.lastCut) < a.cooldown {
		return cur, false
	}
	a.lastCut = now
	a.ceiling = cur
	a.cuts++
	n := max(int(float64(cur)*factor), a.min)
	a.lim.SetLimit(n)
	return n, n != cur
}

// Cuts returns how many backoffs took effect.
func (a *AIMD) Cuts() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cuts
}
