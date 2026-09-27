package engine

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	"cfscan/internal/ranges"
	"cfscan/internal/stats"
)

// blockStat accumulates evidence about one /24.
type blockStat struct {
	b       *ranges.Block
	tried   [4]uint64 // host octets already probed (for picking fresh ones)
	probed  int
	ok      int
	rtts    []time.Duration // connect times of successful probes
	colos   []string
	traceOK int
	best    netip.Addr // fastest working address seen
	bestRTT time.Duration
}

// success records a working address in the block.
func (s *blockStat) success(ip netip.Addr, rtt time.Duration) {
	s.ok++
	s.rtts = append(s.rtts, rtt)
	if !s.best.IsValid() || rtt < s.bestRTT {
		s.best, s.bestRTT = ip, rtt
	}
}

func (s *blockStat) wasTried(oct uint8) bool { return s.tried[oct>>6]&(1<<(oct&63)) != 0 }
func (s *blockStat) markTried(oct uint8)     { s.tried[oct>>6] |= 1 << (oct & 63) }

// passRate is the smoothed fraction of working probes: (ok+1)/(probed+2), so
// one lucky probe does not outrank nine good ones out of ten.
func (s *blockStat) passRate() float64 { return float64(s.ok+1) / float64(s.probed+2) }

func (s *blockStat) median() time.Duration { return stats.Median(s.rtts) }

func (s *blockStat) colo() string { c, _ := stats.Mode(s.colos); return c }

// quality ranks blocks for deep scanning: reliability squared times a
// latency factor, nudged by colo preference.
func (e *Engine) quality(s *blockStat) float64 {
	if s.ok == 0 {
		return 0
	}
	pr := s.passRate()
	lat := float64(100*time.Millisecond) / float64(100*time.Millisecond+s.median())
	colo := 0.9
	if c := s.colo(); c != "" {
		if e.preferred(c) {
			colo = 1
		} else {
			colo = 0.8
		}
	}
	return pr * pr * lat * colo
}

func (e *Engine) initBlocks() []*blockStat {
	bs := e.space.Blocks()
	e.blocks = make(map[uint32]*blockStat, len(bs))
	all := make([]*blockStat, len(bs))
	for i := range bs {
		s := &blockStat{b: &bs[i]}
		e.blocks[bs[i].Base] = s
		all[i] = s
	}
	return all
}

func (e *Engine) blockOf(ip netip.Addr) *blockStat {
	if e.blocks == nil {
		return nil
	}
	return e.blocks[ranges.U32(ip)&^0xff]
}

// fresh returns up to n random, not yet probed addresses of s and marks them.
func (e *Engine) fresh(s *blockStat, n int) []netip.Addr {
	var idx []int
	for i := range s.b.Size() {
		if !s.wasTried(s.b.Octet(i)) {
			idx = append(idx, i)
		}
	}
	e.rng.Shuffle(len(idx), func(i, j int) { idx[i], idx[j] = idx[j], idx[i] })
	out := make([]netip.Addr, 0, min(n, len(idx)))
	for _, i := range idx[:min(n, len(idx))] {
		oct := s.b.Octet(i)
		s.markTried(oct)
		out = append(out, ranges.FromU32(s.b.Base|uint32(oct)))
	}
	return out
}

// record folds an outcome into block statistics and, if it succeeded, the
// candidate pool.
func (e *Engine) record(o outcome, traced bool) {
	if s := e.blockOf(o.ip); s != nil {
		s.probed++
		if o.ok() {
			s.success(o.ip, o.s.connect)
			if o.s.colo != "" {
				s.colos = append(s.colos, o.s.colo)
			}
			if traced {
				s.traceOK++
			}
		}
	}
	if o.ok() {
		e.remember(o.ip, o.s, traced)
	}
}

// area groups the blocks of one /16.
type area struct {
	id     uint32
	blocks []*blockStat
}

func (a *area) totals() (probed, ok int, rtts []time.Duration) {
	for _, b := range a.blocks {
		probed += b.probed
		ok += b.ok
		rtts = append(rtts, b.rtts...)
	}
	return probed, ok, rtts
}

// quality is the area's smoothed pass rate times a latency factor.
func (a *area) quality() float64 {
	probed, ok, rtts := a.totals()
	if ok == 0 {
		return 0
	}
	pr := float64(ok+1) / float64(probed+2)
	return pr * float64(100*time.Millisecond) / float64(100*time.Millisecond+stats.Median(rtts))
}

// areas groups blocks by /16, in address order.
func areas(all []*blockStat) []*area {
	var out []*area
	for _, b := range all {
		id := b.b.Area()
		if n := len(out); n == 0 || out[n-1].id != id {
			out = append(out, &area{id: id})
		}
		out[len(out)-1].blocks = append(out[len(out)-1].blocks, b)
	}
	return out
}

// spread picks n blocks round-robin across /16s in random order, so a sample
// covers every area before it doubles up on any.
func (e *Engine) spread(all []*blockStat, n int) []*blockStat {
	as := areas(all)
	queues := make([][]*blockStat, len(as))
	for i, a := range as {
		q := slices.Clone(a.blocks)
		e.rng.Shuffle(len(q), func(i, j int) { q[i], q[j] = q[j], q[i] })
		queues[i] = q
	}
	e.rng.Shuffle(len(queues), func(i, j int) { queues[i], queues[j] = queues[j], queues[i] })
	out := make([]*blockStat, 0, min(n, len(all)))
	for len(out) < n {
		progress := false
		for i := range queues {
			if len(out) == n {
				break
			}
			if len(queues[i]) == 0 {
				continue
			}
			out = append(out, queues[i][0])
			queues[i] = queues[i][1:]
			progress = true
		}
		if !progress {
			break
		}
	}
	return out
}

func (e *Engine) shuffle(bs []*blockStat) {
	e.rng.Shuffle(len(bs), func(i, j int) { bs[i], bs[j] = bs[j], bs[i] })
}

// byLatency sorts blocks with at least one success by median connect time.
func byLatency(bs []*blockStat) []*blockStat {
	var out []*blockStat
	for _, b := range bs {
		if b.ok > 0 {
			out = append(out, b)
		}
	}
	slices.SortStableFunc(out, func(a, b *blockStat) int {
		if c := cmp.Compare(a.median(), b.median()); c != 0 {
			return c
		}
		return cmp.Compare(b.passRate(), a.passRate())
	})
	return out
}
