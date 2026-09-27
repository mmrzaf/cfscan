package engine

import (
	"cmp"
	"context"
	"math"
	"net/netip"
	"slices"
	"time"

	"cfscan/internal/score"
)

// discover runs the quick/smart funnel and returns verified candidates for
// the finals, best first.
//
//  1. sweep    one address per /24 (all of them, or a spread sample)
//  2. expand   quick: more /24s from the /16s that look best
//     rescue   smart: a second chance for failed /24s in /16s that mostly work
//  3. confirm  more addresses of the fastest /24s, checked with a full trace
//  4. deep     every address of the best /24s, then trace the fastest ones
func (e *Engine) discover(ctx context.Context) []*candidate {
	all := e.initBlocks()

	var sweep []*blockStat
	if n := e.cfg.SampleBlocks; n > 0 && n < len(all) {
		sweep = e.spread(all, n)
	} else {
		sweep = slices.Clone(all)
	}
	e.shuffle(sweep)
	totals := e.probeBlocks(ctx, "sweep", sweep)
	if ctx.Err() != nil {
		return nil
	}

	if n := e.cfg.ExpandBlocks; n > 0 {
		totals = append(totals, e.probeBlocks(ctx, "expand", e.expansion(all, n))...)
	}
	if e.cfg.Rescue {
		totals = append(totals, e.probeBlocks(ctx, "rescue", e.rescuable(all))...)
	}
	if ctx.Err() != nil {
		return nil
	}
	e.adaptTimeout(totals)

	e.confirm(ctx, e.confirmSet(all))
	if ctx.Err() != nil {
		return nil
	}
	e.deep(ctx, e.deepSet(all))
	if ctx.Err() != nil {
		return nil
	}
	return e.finalists(e.verified())
}

// probeBlocks handshakes one fresh address in each block and returns the
// handshake times of the successes.
func (e *Engine) probeBlocks(ctx context.Context, name string, blocks []*blockStat) []time.Duration {
	ips := make([]netip.Addr, 0, len(blocks))
	for _, b := range blocks {
		ips = append(ips, e.fresh(b, 1)...)
	}
	var totals []time.Duration
	if len(ips) == 0 {
		return nil
	}
	e.run(ctx, batch{
		name:     name,
		total:    len(ips),
		targets:  slices.Values(ips),
		attempts: 1,
		check:    e.handshakeCheck,
		sink: func(o outcome) {
			e.record(o, false)
			if o.ok() {
				totals = append(totals, o.s.total)
			}
		},
	})
	return totals
}

// expansion picks up to n unsampled blocks from the /16s that did best in
// the sample, in proportion to how well each did.
func (e *Engine) expansion(all []*blockStat, n int) []*blockStat {
	type scored struct {
		a     *area
		q     float64
		fresh []*blockStat
	}
	var cands []scored
	var sum float64
	for _, a := range areas(all) {
		q := a.quality()
		if q == 0 {
			continue
		}
		var fresh []*blockStat
		for _, b := range a.blocks {
			if b.probed == 0 {
				fresh = append(fresh, b)
			}
		}
		if len(fresh) == 0 {
			continue
		}
		cands = append(cands, scored{a, q, fresh})
		sum += q
	}
	slices.SortStableFunc(cands, func(x, y scored) int { return cmp.Compare(y.q, x.q) })

	var out []*blockStat
	for _, c := range cands {
		if len(out) >= n {
			break
		}
		quota := int(math.Ceil(float64(n) * c.q / sum))
		e.shuffle(c.fresh)
		out = append(out, c.fresh[:min(quota, len(c.fresh), n-len(out))]...)
	}
	e.shuffle(out)
	return out
}

// rescuable returns blocks whose only probe failed although most of their
// /16 works: probably an unlucky address or a lost packet, not a bad block.
// If nothing at all worked, every failed block gets a second chance: the
// canaries prove Cloudflare is reachable, so a sweep without a single
// success is more likely bad luck than a fully blocked space.
func (e *Engine) rescuable(all []*blockStat) []*blockStat {
	var out, failed []*blockStat
	anyOK := false
	for _, a := range areas(all) {
		probed, ok, _ := a.totals()
		anyOK = anyOK || ok > 0
		for _, b := range a.blocks {
			if b.probed > 0 && b.ok == 0 {
				failed = append(failed, b)
				if probed >= 2 && ok*2 >= probed {
					out = append(out, b)
				}
			}
		}
	}
	if !anyOK {
		out = failed
	}
	e.shuffle(out)
	return out
}

// confirmSet returns the fastest responsive blocks.
func (e *Engine) confirmSet(all []*blockStat) []*blockStat {
	bs := byLatency(all)
	return bs[:min(e.cfg.ConfirmBlocks, len(bs))]
}

// confirm checks ConfirmIPs more addresses of each block with a full trace.
func (e *Engine) confirm(ctx context.Context, blocks []*blockStat) {
	per := make([][]netip.Addr, len(blocks))
	for i, b := range blocks {
		per[i] = e.fresh(b, e.cfg.ConfirmIPs)
	}
	ips := interleave(per)
	if len(ips) == 0 {
		return
	}
	e.run(ctx, batch{
		name:     "confirm",
		total:    len(ips),
		targets:  slices.Values(ips),
		attempts: 2,
		check:    e.traceCheck,
		sink:     func(o outcome) { e.record(o, true) },
	})
}

// deepSet returns the best confirmed blocks, at most BlocksPer16 per /16
// (relaxed if that would leave the set short).
//
// If no block passed a trace in the confirm stage (a handful of unlucky
// addresses can do that on a small space), blocks with handshake evidence
// are used instead: the deep stage's own verification will sort them out.
func (e *Engine) deepSet(all []*blockStat) []*blockStat {
	var bs []*blockStat
	for _, b := range all {
		if b.traceOK > 0 {
			bs = append(bs, b)
		}
	}
	if len(bs) == 0 {
		bs = byLatency(all)
	}
	q := make(map[*blockStat]float64, len(bs))
	for _, b := range bs {
		q[b] = e.quality(b)
	}
	slices.SortStableFunc(bs, func(a, b *blockStat) int {
		if c := cmp.Compare(q[b], q[a]); c != 0 {
			return c
		}
		return cmp.Compare(a.b.Base, b.b.Base)
	})
	return score.Pick(bs, blockAddr, e.cfg.DeepBlocks, 0, e.cfg.BlocksPer16)
}

// deep handshakes every address (or DeepHosts of them) in each block, twice
// if needed, then verifies the DeepVerify fastest per block with a trace.
func (e *Engine) deep(ctx context.Context, blocks []*blockStat) {
	if len(blocks) == 0 {
		return
	}
	per := make([][]netip.Addr, len(blocks))
	for i, b := range blocks {
		n := b.b.Size()
		idx := e.rng.Perm(n)
		if e.cfg.DeepHosts > 0 {
			idx = idx[:min(e.cfg.DeepHosts, n)]
		}
		for _, k := range idx {
			oct := b.b.Octet(k)
			b.markTried(oct)
			per[i] = append(per[i], b.b.Host(k))
		}
	}
	// Interleave blocks so no single /24 receives a burst of connections.
	ips := interleave(per)

	type hit struct {
		ip  netip.Addr
		rtt time.Duration
	}
	hits := map[*blockStat][]hit{}
	e.run(ctx, batch{
		name:     "deep",
		total:    len(ips),
		targets:  slices.Values(ips),
		attempts: 2,
		check:    e.handshakeCheck,
		sink: func(o outcome) {
			e.record(o, false)
			if o.ok() {
				b := e.blockOf(o.ip)
				hits[b] = append(hits[b], hit{o.ip, o.s.connect})
			}
		},
	})
	if ctx.Err() != nil {
		return
	}

	verify := make([][]netip.Addr, 0, len(blocks))
	for _, b := range blocks {
		hs := hits[b]
		slices.SortFunc(hs, func(x, y hit) int {
			if c := cmp.Compare(x.rtt, y.rtt); c != 0 {
				return c
			}
			return x.ip.Compare(y.ip)
		})
		var v []netip.Addr
		for _, h := range hs[:min(e.cfg.DeepVerify, len(hs))] {
			if c := e.seen[h.ip]; c != nil && c.verified {
				continue // already traced in the confirm stage
			}
			v = append(v, h.ip)
		}
		verify = append(verify, v)
	}
	ips = interleave(verify)
	if len(ips) == 0 {
		return
	}
	e.run(ctx, batch{
		name:     "verify",
		total:    len(ips),
		targets:  slices.Values(ips),
		attempts: 2,
		check:    e.traceCheck,
		sink:     func(o outcome) { e.record(o, true) },
	})
}

// finalists picks the finals line-up from ranked candidates: the configured
// number, allowing one more address per /24 than the final list will, so the
// finals can choose the best within a strong /24.
func (e *Engine) finalists(ranked []*candidate) []*candidate {
	per24 := 0
	if e.cfg.MaxPer24 > 0 {
		per24 = e.cfg.MaxPer24 + 1
	}
	return score.Pick(ranked, func(c *candidate) netip.Addr { return c.ip }, e.cfg.Finalists, per24, 0)
}

// interleave merges lists round-robin: a1 b1 c1 a2 b2 c2 ...
func interleave(lists [][]netip.Addr) []netip.Addr {
	var out []netip.Addr
	for i := 0; ; i++ {
		added := false
		for _, l := range lists {
			if i < len(l) {
				out = append(out, l[i])
				added = true
			}
		}
		if !added {
			return out
		}
	}
}

func blockAddr(b *blockStat) netip.Addr { return b.b.Prefix().Addr() }
