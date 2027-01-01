package engine

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"cfscan/internal/config"
	"cfscan/internal/ranges"
	"cfscan/internal/score"
)

// Result is everything a scan learned.
type Result struct {
	Mode        config.Mode
	SNI         string
	Started     time.Time
	Elapsed     time.Duration
	Seed        uint64
	Partial     bool // interrupted before finishing
	Network     Network
	Canaries    []netip.Addr
	Hiccups     int           // times the network failed (outages and blips)
	Congestion  int           // times canaries showed the link was congested
	Concurrency int           // concurrency limit the scan settled at
	Baseline    time.Duration // quiet canary handshake time
	Timeout     time.Duration // final adaptive handshake timeout
	Stages      []StageStat
	Ranges      []RangeStat
	// Finalists are every address that reached the finals, best first,
	// rejected ones last.
	Finalists []Finalist
	// Best is the recommended list: the top finalists, spread across /24s
	// and /16s.
	Best     []Finalist
	Warnings []string
}

// Network describes the client as Cloudflare sees it.
type Network struct {
	ClientIP string `json:"client_ip"` // public address
	Location string `json:"location"`  // country code
	Colo     string `json:"colo"`      // colo serving the best canary
}

// StageStat summarizes one stage.
type StageStat struct {
	Name     string
	Probed   int
	OK       int
	Failures map[string]int // by failure kind
	Elapsed  time.Duration
}

// RangeStat summarizes what was learned about one input prefix.
type RangeStat struct {
	Prefix       netip.Prefix
	Blocks       int // /24 blocks in scope
	BlocksProbed int
	BlocksOK     int // blocks with at least one working address
	Probed       int
	OK           int
	Best         netip.Addr // lowest-latency working address found, if any
	BestRTT      time.Duration
}

// Finalist is an address that reached the final evaluation.
type Finalist struct {
	IP         netip.Addr
	Colo       string
	ColoStable bool          // every round was served by the same colo
	RTT        time.Duration // median TCP connect time
	P90        time.Duration // 90th percentile TCP connect time
	Jitter     time.Duration
	TTFB       time.Duration // median edge time-to-first-byte
	Loss       float64       // fraction of failed rounds
	Rounds     int
	Proto      string  // negotiated HTTP protocol, e.g. "HTTP/2.0"
	Hold       string  // "ok", a failure reason, or "" when not run
	Down       float64 // Mbit/s, -1 when not measured
	Up         float64 // Mbit/s, -1 when not measured
	SpeedNote  string  // why a speed measurement is missing or partial
	Origin     time.Duration
	Score      float64
	Rejected   string // why the address was excluded, "" if it was not
	complete   bool   // went through every test the scan requires
}

// provisional turns candidates into unevaluated finalists, used when a scan
// is interrupted before the finals.
func (e *Engine) provisional(cs []*candidate) []*Finalist {
	out := make([]*Finalist, 0, len(cs))
	for _, c := range cs {
		f := &Finalist{IP: c.ip, Colo: c.colo, RTT: c.rtt, P90: c.rtt, Down: -1, Up: -1}
		f.Score = score.Score(score.Input{
			RTT: c.rtt, P90: c.rtt, Down: -1, Up: -1,
			Colo: score.MatchColo(c.colo, e.cfg.PreferColos),
		}, e.cfg.Weights)
		f.complete = true
		out = append(out, f)
	}
	return out
}

// finish ranks finalists, picks the best, and completes the result.
func (e *Engine) finish(fs []*Finalist) *Result {
	r := e.res
	slices.SortStableFunc(fs, func(a, b *Finalist) int {
		if ra, rb := a.Rejected != "", b.Rejected != ""; ra != rb {
			if ra {
				return 1
			}
			return -1
		}
		if a.complete != b.complete {
			if a.complete {
				return -1
			}
			return 1
		}
		switch {
		case a.Score > b.Score:
			return -1
		case a.Score < b.Score:
			return 1
		case a.RTT != b.RTT:
			if a.RTT < b.RTT {
				return -1
			}
			return 1
		}
		return a.IP.Compare(b.IP)
	})

	var eligible []*Finalist
	for _, f := range fs {
		r.Finalists = append(r.Finalists, *f)
		if f.Rejected == "" && f.complete {
			eligible = append(eligible, f)
		}
	}
	for _, f := range score.Pick(eligible, func(f *Finalist) netip.Addr { return f.IP }, e.cfg.Top, e.cfg.MaxPer24, e.cfg.MaxPer16) {
		r.Best = append(r.Best, *f)
	}

	r.Canaries = e.mon.Canaries()
	r.Hiccups = int(e.hiccups.Load())
	r.Congestion = int(e.congestion.Load())
	r.Concurrency = e.lim.Limit()
	r.Baseline = e.mon.Baseline()
	r.Timeout = e.probeTimeout()
	r.Ranges = e.rangeStats(r.Finalists)
	r.Elapsed = time.Since(r.Started)
	return r
}

func (e *Engine) rangeStats(fs []Finalist) []RangeStat {
	if e.blocks == nil {
		return nil
	}
	var out []RangeStat
	for _, p := range e.space.Prefixes() {
		rs := RangeStat{Prefix: p}
		for _, b := range e.blocks {
			if !p.Contains(ranges.FromU32(b.b.Base)) {
				continue
			}
			rs.Blocks++
			rs.Probed += b.probed
			rs.OK += b.ok
			if b.probed > 0 {
				rs.BlocksProbed++
			}
			if b.ok > 0 {
				rs.BlocksOK++
			}
		}
		consider := func(ip netip.Addr, rtt time.Duration) {
			if p.Contains(ip) && rtt > 0 && (!rs.Best.IsValid() || rtt < rs.BestRTT) {
				rs.Best, rs.BestRTT = ip, rtt
			}
		}
		for _, f := range fs {
			if f.Rejected == "" {
				consider(f.IP, f.RTT)
			}
		}
		if !rs.Best.IsValid() {
			// Nothing from this range reached the finals: fall back to the
			// fastest single measurement.
			for _, b := range e.blocks {
				if b.best.IsValid() {
					consider(b.best, b.bestRTT)
				}
			}
		}
		if rs.Blocks > 0 {
			out = append(out, rs)
		}
	}
	return out
}

// summary formats a one-line account of a stage.
func (s StageStat) summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-9s %d probed, %d ok (%.0f%%) in %s", s.Name, s.Probed, s.OK, pct(s.OK, s.Probed), round(s.Elapsed))
	if f := s.TopFailures(3); f != "" {
		b.WriteString(" · failures: ")
		b.WriteString(f)
	}
	return b.String()
}

// TopFailures lists the n most common failure kinds, e.g. "timeout 310, reset 12".
func (s StageStat) TopFailures(n int) string {
	type kv struct {
		k string
		v int
	}
	kvs := make([]kv, 0, len(s.Failures))
	for k, v := range s.Failures {
		kvs = append(kvs, kv{k, v})
	}
	sort.Slice(kvs, func(i, j int) bool {
		if kvs[i].v != kvs[j].v {
			return kvs[i].v > kvs[j].v
		}
		return kvs[i].k < kvs[j].k
	})
	parts := make([]string, 0, n)
	for i, x := range kvs {
		if i == n {
			break
		}
		parts = append(parts, fmt.Sprintf("%s %d", x.k, x.v))
	}
	return strings.Join(parts, ", ")
}

func pct(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return 100 * float64(a) / float64(b)
}
