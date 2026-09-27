package engine

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"cfscan/internal/probe"
	"cfscan/internal/score"
	"cfscan/internal/stats"
)

// finalist wraps a Finalist with the raw samples behind it.
type finalist struct {
	*Finalist
	connects []time.Duration
	ttfbs    []time.Duration
	colos    []string
	protos   []string
	fails    int
	lastErr  error
	tested   bool // bandwidth measured
}

func (f *finalist) alive() bool { return f.Rejected == "" }

// finals evaluates candidates thoroughly and returns them scored. Each step
// only spends time on addresses that survived the previous ones.
func (e *Engine) finals(ctx context.Context, cands []*candidate) []*Finalist {
	fs := make([]*finalist, len(cands))
	for i, c := range cands {
		fs[i] = &finalist{Finalist: &Finalist{IP: c.ip, Colo: c.colo, Down: -1, Up: -1}}
	}
	e.rounds(ctx, fs)
	e.summarize(fs)
	if e.cfg.Hold > 0 {
		e.holdTest(ctx, fs)
	}
	if e.cfg.Speed {
		e.speedTest(ctx, fs)
	}
	if e.cfg.Origin != nil {
		e.originTest(ctx, fs)
	}

	partial := ctx.Err() != nil
	out := make([]*Finalist, len(fs))
	for i, f := range fs {
		f.Score = score.Score(e.input(f.Finalist), e.cfg.Weights)
		f.complete = f.Rounds > 0 && (partial || !e.speedRanked || f.tested)
		out[i] = f.Finalist
	}
	return out
}

func (e *Engine) input(f *Finalist) score.Input {
	return score.Input{
		RTT:    f.RTT,
		P90:    f.P90,
		Jitter: f.Jitter,
		Loss:   f.Loss,
		Down:   f.Down,
		Up:     f.Up,
		Colo:   score.MatchColo(f.Colo, e.cfg.PreferColos),
		Origin: f.Origin,
	}
}

// rounds re-checks every finalist with a full trace, Rounds times, spaced
// RoundInterval apart. Rounds are judged once the health monitor has settled:
// a round during which the network degraded is thrown away and replaced, so
// a hiccup cannot count as loss against every address at once.
func (e *Engine) rounds(ctx context.Context, fs []*finalist) {
	type res struct {
		s   sample
		err error
	}
	type round struct {
		start, end time.Time
		out        []res
	}
	want := e.cfg.Rounds
	e.obs.Stage("finals", len(fs)*want)
	var kept []round
	var lastStart time.Time
	discarded := 0
	for len(kept) < want && ctx.Err() == nil {
		var batch []round
		for len(kept)+len(batch) < want && ctx.Err() == nil {
			if !lastStart.IsZero() {
				sleep(ctx, time.Until(lastStart.Add(e.cfg.RoundInterval)))
			}
			if e.mon.WaitHealthy(ctx) != nil {
				break
			}
			r := round{start: time.Now(), out: make([]res, len(fs))}
			lastStart = r.start
			parallel(ctx, len(fs), 16, func(i int) {
				s, err := e.traceCheck(ctx, fs[i].IP)
				r.out[i] = res{s, err}
			})
			r.end = time.Now()
			if ctx.Err() != nil {
				break
			}
			for _, x := range r.out {
				e.obs.Advance(x.err == nil)
			}
			batch = append(batch, r)
		}
		if ctx.Err() != nil || len(batch) == 0 {
			break
		}
		if e.mon.Settle(ctx, batch[len(batch)-1].end) != nil {
			break
		}
		for _, r := range batch {
			if discarded < want && e.mon.DegradedDuring(r.start, r.end) {
				discarded++
				continue
			}
			kept = append(kept, r)
		}
		if len(kept) < want && discarded > 0 {
			e.obs.Logf("finals    %d round(s) disturbed by network hiccups; repeating them", discarded)
		}
	}
	for _, r := range kept {
		for i, x := range r.out {
			f := fs[i]
			f.Rounds++
			if x.err != nil {
				f.fails++
				f.lastErr = x.err
				continue
			}
			f.connects = append(f.connects, x.s.connect)
			f.ttfbs = append(f.ttfbs, x.s.ttfb)
			f.colos = append(f.colos, x.s.colo)
			f.protos = append(f.protos, x.s.proto)
		}
	}
	if len(kept) > 0 {
		e.obs.Logf("finals    %d addresses × %d rounds", len(fs), len(kept))
	}
}

// summarize turns round samples into metrics and rejects lossy addresses.
func (e *Engine) summarize(fs []*finalist) {
	for _, f := range fs {
		f.RTT = stats.Median(f.connects)
		f.P90 = stats.Percentile(f.connects, 0.9)
		f.Jitter = stats.Jitter(f.connects)
		f.TTFB = stats.Median(f.ttfbs)
		if c, stable := stats.Mode(f.colos); c != "" {
			f.Colo, f.ColoStable = c, stable
		}
		f.Proto, _ = stats.Mode(f.protos)
		if f.Rounds == 0 {
			continue
		}
		f.Loss = float64(f.fails) / float64(f.Rounds)
		if f.Loss > e.cfg.MaxLoss {
			f.Rejected = fmt.Sprintf("loss %.0f%% over %d rounds (%s)", 100*f.Loss, f.Rounds, errText(f.lastErr))
		}
	}
}

// holdTest keeps a connection to every surviving finalist open for Hold,
// all at once (the test is mostly idle waiting).
func (e *Engine) holdTest(ctx context.Context, fs []*finalist) {
	alive := survivors(fs)
	if len(alive) == 0 || ctx.Err() != nil {
		return
	}
	e.obs.Stage("hold", len(alive))
	interval := max(e.cfg.Hold/5, 10*time.Millisecond)
	type res struct {
		h          probe.Hold
		err        error
		start, end time.Time
	}
	out := make([]res, len(alive))
	hold := func(idx []int) {
		parallel(ctx, len(idx), 32, func(k int) {
			i := idx[k]
			start := time.Now()
			h, err := e.prober.Hold(ctx, alive[i].IP, e.cfg.Hold, interval, e.traceTimeout())
			out[i] = res{h, err, start, time.Now()}
			if ctx.Err() == nil {
				e.obs.Advance(err == nil)
			}
		})
	}
	all := make([]int, len(alive))
	for i := range all {
		all[i] = i
	}
	hold(all)
	if ctx.Err() != nil {
		return
	}
	// Give failures that overlapped a network problem one more chance.
	var retry []int
	var last time.Time
	for _, r := range out {
		if r.err != nil && r.end.After(last) {
			last = r.end
		}
	}
	if !last.IsZero() && e.mon.Settle(ctx, last) == nil {
		for i, r := range out {
			if r.err != nil && e.mon.DegradedDuring(r.start, r.end) {
				retry = append(retry, i)
			}
		}
		if len(retry) > 0 {
			e.obs.Logf("hold      re-testing %d addresses that failed while the network was unhealthy", len(retry))
			e.obs.Stage("hold retry", len(retry))
			hold(retry)
		}
	}
	if ctx.Err() != nil {
		return
	}
	for i, f := range alive {
		r := out[i]
		if r.h.Proto != "" {
			f.Proto = r.h.Proto
		}
		switch {
		case r.err != nil:
			f.Hold = errText(r.err)
			f.Rejected = "connection hold failed: " + f.Hold
		case e.cfg.RequireH2 && r.h.Proto != "HTTP/2.0":
			f.Hold = "ok"
			f.Rejected = "no HTTP/2 on a held connection (" + r.h.Proto + ")"
		default:
			f.Hold = "ok"
		}
	}
	e.obs.Logf("hold      %d of %d kept a connection alive for %s", len(survivors(alive)), len(alive), round(e.cfg.Hold))
}

// speedGiveUp is how many addresses in a row may fail every bandwidth test
// before the speed host is deemed unreachable.
const speedGiveUp = 3

// speedTest measures bandwidth of the most promising survivors, one at a
// time so they do not compete for the link. Canary checks pause meanwhile:
// a saturated link would make them look slow.
func (e *Engine) speedTest(ctx context.Context, fs []*finalist) {
	alive := survivors(fs)
	if len(alive) == 0 || ctx.Err() != nil {
		return
	}
	pre := make(map[*finalist]float64, len(alive))
	for _, f := range alive {
		pre[f] = score.Score(e.input(f.Finalist), e.cfg.Weights)
	}
	slices.SortStableFunc(alive, func(a, b *finalist) int { return cmp.Compare(pre[b], pre[a]) })
	set := score.Pick(alive, func(f *finalist) netip.Addr { return f.IP }, e.cfg.SpeedSet(), e.cfg.MaxPer24, e.cfg.MaxPer16)

	e.obs.Stage("speed", len(set))
	e.mon.Pause()
	defer e.mon.Resume()
	var lastErr error
	measured, failedInARow := 0, 0
	for _, f := range set {
		if ctx.Err() != nil {
			break
		}
		// Nothing has worked through several different addresses: the speed
		// host itself is unreachable. Stop instead of timing out on each.
		if measured == 0 && failedInARow == speedGiveUp {
			break
		}
		r := e.prober.Speed(ctx, f.IP, e.cfg.SpeedHost, e.cfg.DownBytes, e.cfg.UpBytes, e.cfg.SpeedTimeout)
		if r.DownErr != nil && r.UpErr != nil && ctx.Err() == nil {
			r = e.prober.Speed(ctx, f.IP, e.cfg.SpeedHost, e.cfg.DownBytes, e.cfg.UpBytes, e.cfg.SpeedTimeout)
		}
		if ctx.Err() != nil {
			break
		}
		f.tested = true
		f.Down, f.Up = 0, 0
		var notes []string
		if e.cfg.DownBytes > 0 {
			if r.DownErr != nil {
				notes = append(notes, "download "+errText(r.DownErr))
				lastErr = r.DownErr
			} else {
				f.Down = r.Down.Mbps()
				if r.Down.Partial {
					notes = append(notes, "download cut short")
				}
			}
		} else {
			f.Down = -1
		}
		if e.cfg.UpBytes > 0 {
			if r.UpErr != nil {
				notes = append(notes, "upload "+errText(r.UpErr))
				lastErr = r.UpErr
			} else {
				f.Up = r.Up.Mbps()
				if r.Up.Partial {
					notes = append(notes, "upload cut short")
				}
			}
		} else {
			f.Up = -1
		}
		if r.DownErr == nil || r.UpErr == nil {
			measured++
			failedInARow = 0
		} else {
			failedInARow++
		}
		f.SpeedNote = strings.Join(notes, "; ")
		e.obs.Advance(r.DownErr == nil && r.UpErr == nil)
	}
	if ctx.Err() != nil {
		return
	}
	if measured == 0 {
		for _, f := range set {
			f.tested, f.Down, f.Up = false, -1, -1
		}
		e.warnf("bandwidth tests through %s failed for every address (%s); speed was left out of the ranking (use --speed-host, or --no-speed)",
			e.cfg.SpeedHost, errText(lastErr))
		return
	}
	e.speedRanked = true
	e.obs.Logf("speed     measured %d of %d addresses", measured, len(set))
}

// originTest measures end-to-end time to the user's origin through every
// survivor. If it fails through every address, the origin (not the
// addresses) is at fault and the test is ignored.
func (e *Engine) originTest(ctx context.Context, fs []*finalist) {
	alive := survivors(fs)
	if len(alive) == 0 || ctx.Err() != nil {
		return
	}
	e.obs.Stage("origin", len(alive))
	errs := make([]error, len(alive))
	parallel(ctx, len(alive), 8, func(i int) {
		f := alive[i]
		o, err := e.prober.Origin(ctx, f.IP, e.cfg.Origin, e.cfg.OriginRequests, e.cfg.Timeout*2)
		errs[i] = err
		if err == nil {
			f.Origin = stats.Median(o.TTFB)
		}
		e.obs.Advance(err == nil)
	})
	if ctx.Err() != nil {
		return
	}
	ok := 0
	var lastErr error
	for _, err := range errs {
		if err == nil {
			ok++
		} else {
			lastErr = err
		}
	}
	if ok == 0 {
		for _, f := range alive {
			f.Origin = 0
		}
		e.warnf("the origin check failed through every address (%s); it was left out of the ranking. Check --origin", errText(lastErr))
		return
	}
	for i, f := range alive {
		if errs[i] != nil {
			f.Rejected = "origin unreachable through this address: " + errText(errs[i])
		}
	}
	e.obs.Logf("origin    reachable through %d of %d addresses", ok, len(alive))
}

func survivors(fs []*finalist) []*finalist {
	var out []*finalist
	for _, f := range fs {
		if f.alive() && f.Rounds > 0 {
			out = append(out, f)
		}
	}
	return out
}
