package throttle

import (
	"sync"
	"time"
)

// AIMD adjusts a Limiter with additive increase / multiplicative decrease,
// the same control law TCP uses for congestion. Scanning grows gently while
// the network stays healthy and backs off hard the moment it does not. That
// protects results from self-inflicted packet loss and keeps the ISP from
// flagging the scan.
type AIMD struct {
	lim      *Limiter
	min, max int
	step     int
	cooldown time.Duration
	now      func() time.Time

	mu      sync.Mutex
	lastCut time.Time
}

// NewAIMD controls lim between lo and hi, growing by step per Increase. After
// a decrease, further decreases and increases are ignored for cooldown so one
// incident is not punished repeatedly.
func NewAIMD(lim *Limiter, lo, hi, step int, cooldown time.Duration) *AIMD {
	lo = max(lo, 1)
	hi = max(hi, lo)
	return &AIMD{lim: lim, min: lo, max: hi, step: max(step, 1), cooldown: cooldown, now: time.Now}
}

// Increase grows the limit by one step, up to the maximum.
func (a *AIMD) Increase() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	cur := a.lim.Limit()
	if !a.lastCut.IsZero() && a.now().Sub(a.lastCut) < a.cooldown {
		return cur
	}
	n := min(cur+a.step, a.max)
	if n != cur {
		a.lim.SetLimit(n)
	}
	return n
}

// Decrease halves the limit, down to the minimum. It reports whether the
// limit changed (false while cooling down).
func (a *AIMD) Decrease() (int, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	cur := a.lim.Limit()
	now := a.now()
	if !a.lastCut.IsZero() && now.Sub(a.lastCut) < a.cooldown {
		return cur, false
	}
	a.lastCut = now
	n := max(cur/2, a.min)
	a.lim.SetLimit(n)
	return n, n != cur
}
