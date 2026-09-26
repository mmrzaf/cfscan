package engine

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"time"

	"cfscan/internal/score"
)

// adaptAfter is how many successful handshakes full mode collects before it
// tightens the timeout.
const adaptAfter = 2000

// exhaustive handshakes every address in the space in random order, then
// verifies the fastest ones (at most four per /24) with a trace.
func (e *Engine) exhaustive(ctx context.Context) []*candidate {
	e.initBlocks()
	n := e.space.NumHosts()
	order := make([]uint32, n)
	for i := range order {
		order[i] = uint32(i)
	}
	e.rng.Shuffle(n, func(i, j int) { order[i], order[j] = order[j], order[i] })

	type hit struct {
		ip  netip.Addr
		rtt time.Duration
	}
	var hits []hit
	totals := make([]time.Duration, 0, adaptAfter)
	adapted := false
	e.run(ctx, batch{
		name:  "sweep",
		total: n,
		targets: func(yield func(netip.Addr) bool) {
			for _, i := range order {
				if !yield(e.space.Host(int(i))) {
					return
				}
			}
		},
		attempts: 1,
		check:    e.handshakeCheck,
		sink: func(o outcome) {
			// Recorded by hand: keeping a map entry per working address
			// would cost hundreds of megabytes.
			b := e.blockOf(o.ip)
			b.probed++
			if !o.ok() {
				return
			}
			b.ok++
			b.rtts = append(b.rtts, o.s.connect)
			hits = append(hits, hit{o.ip, o.s.connect})
			if !adapted {
				totals = append(totals, o.s.total)
				if len(totals) == adaptAfter {
					e.adaptTimeout(totals)
					adapted = true
				}
			}
		},
	})
	order = nil
	if !adapted {
		e.adaptTimeout(totals)
	}

	slices.SortFunc(hits, func(a, b hit) int {
		if c := cmp.Compare(a.rtt, b.rtt); c != 0 {
			return c
		}
		return a.ip.Compare(b.ip)
	})
	best := score.Pick(hits, func(h hit) netip.Addr { return h.ip }, e.cfg.VerifyIPs, 4, 0)
	if ctx.Err() != nil {
		for _, h := range best {
			e.remember(h.ip, sample{connect: h.rtt}, false)
		}
		return nil
	}

	ips := make([]netip.Addr, len(best))
	for i, h := range best {
		ips[i] = h.ip
	}
	e.run(ctx, batch{
		name:     "verify",
		total:    len(ips),
		targets:  slices.Values(ips),
		attempts: 2,
		check:    e.traceCheck,
		sink:     func(o outcome) { e.record(o, true) },
	})
	if ctx.Err() != nil {
		return nil
	}
	return e.finalists(e.verified())
}

// screen checks user-supplied addresses: a handshake (with one retry), then
// a trace for those that answer.
func (e *Engine) screen(ctx context.Context, ips []netip.Addr) []*candidate {
	var alive []netip.Addr
	e.run(ctx, batch{
		name:     "handshake",
		total:    len(ips),
		targets:  slices.Values(ips),
		attempts: 2,
		check:    e.handshakeCheck,
		sink: func(o outcome) {
			if o.ok() {
				alive = append(alive, o.ip)
				e.remember(o.ip, o.s, false)
			}
		},
	})
	if ctx.Err() != nil || len(alive) == 0 {
		return nil
	}
	e.run(ctx, batch{
		name:     "verify",
		total:    len(alive),
		targets:  slices.Values(alive),
		attempts: 2,
		check:    e.traceCheck,
		sink:     func(o outcome) { e.record(o, true) },
	})
	if ctx.Err() != nil {
		return nil
	}
	return e.finalists(e.verified())
}
