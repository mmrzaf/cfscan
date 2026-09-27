package engine

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"cfscan/internal/canary"
	"cfscan/internal/score"
)

// Bootstrap sample sizes: small enough to finish in seconds, spread across
// every /16 so one filtered area cannot hide the rest.
var bootstrapRounds = []int{192, 512}

// bootstrap finds canaries, starts the health monitor, calibrates the
// handshake timeout and identifies the client network.
func (e *Engine) bootstrap(ctx, bg context.Context) error {
	var found []canary.Candidate
	var totals []time.Duration
	var last StageStat
	// The sample is small and the concurrency controller is not running
	// yet: probe the whole sample at once instead of creeping through it at
	// the starting limit with the long initial timeout. Afterwards the
	// controller starts from the normal, cautious limit.
	defer e.lim.SetLimit(e.lim.Limit())
	for _, n := range bootstrapRounds {
		blocks := e.spread(e.pool(), n)
		ips := make([]netip.Addr, len(blocks))
		for i, b := range blocks {
			ips[i] = b.b.Host(e.rng.IntN(b.b.Size()))
		}
		e.lim.SetLimit(min(e.cfg.Concurrency, len(ips)))
		last = e.run(ctx, batch{
			name:     "bootstrap",
			total:    len(ips),
			targets:  slices.Values(ips),
			attempts: 1,
			check:    e.handshakeCheck,
			sink: func(o outcome) {
				if o.ok() {
					found = append(found, canary.Candidate{IP: o.ip, RTT: o.s.total})
					totals = append(totals, o.s.total)
				}
			},
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if len(found) >= e.cfg.Canaries {
			break
		}
	}
	if len(found) == 0 {
		return fmt.Errorf("no Cloudflare address answered (%d tried; %s). Check your connection, and whether port %d or the SNI %q is blocked on this network",
			last.Probed, orNone(last.TopFailures(3)), e.cfg.Port, e.cfg.SNI)
	}

	slices.SortFunc(found, func(a, b canary.Candidate) int {
		if a.RTT != b.RTT {
			if a.RTT < b.RTT {
				return -1
			}
			return 1
		}
		return a.IP.Compare(b.IP)
	})
	// One canary per /16 where possible: they should fail together only when
	// the network does.
	picked := score.Pick(found, func(c canary.Candidate) netip.Addr { return c.IP }, e.cfg.Canaries+8, 1, 1)

	e.adaptTimeout(totals)
	e.mon = canary.New(canary.Config{Size: e.cfg.Canaries, Interval: e.cfg.CanaryInterval}, e.canaryCheck, picked)
	e.mon.SetTimeout(e.probeTimeout)
	e.mon.OnChange(func(healthy bool) {
		if healthy {
			e.obs.Logf("network recovered; resuming")
			return
		}
		e.hiccups.Add(1)
		n, _ := e.aimd.Decrease()
		e.obs.Logf("network degraded; pausing (concurrency now %d), failed probes will be retried", n)
	})
	go e.mon.Run(bg)

	return e.identify(ctx, picked)
}

// pool returns the blocks to draw canaries from, without touching the
// per-block scan statistics.
func (e *Engine) pool() []*blockStat {
	bs := e.space.Blocks()
	out := make([]*blockStat, len(bs))
	for i := range bs {
		out[i] = &blockStat{b: &bs[i]}
	}
	return out
}

func (e *Engine) canaryCheck(ctx context.Context, ip netip.Addr) (time.Duration, error) {
	hs, err := e.prober.Handshake(ctx, ip)
	return hs.Total(), err
}

// identify runs a trace through the best canaries to learn who we are, and
// fails early if HTTPS through Cloudflare does not work at all: every later
// stage depends on it.
func (e *Engine) identify(ctx context.Context, cands []canary.Candidate) error {
	var lastErr error
	for i, c := range cands {
		if i == 3 {
			break
		}
		tctx, cancel := context.WithTimeout(ctx, e.traceTimeout())
		t, err := e.prober.Trace(tctx, c.IP)
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			lastErr = err
			continue
		}
		e.res.Network = Network{ClientIP: t.ClientIP, Location: t.Loc, Colo: t.Colo}
		e.obs.Logf("network: you are %s (%s); served by %s; canaries %s; baseline handshake %s",
			orNone(t.ClientIP), orNone(t.Loc), t.Colo, addrList(e.mon.Canaries()), round(e.mon.Baseline()))
		if t.Loc != "" && t.Loc != "IR" {
			e.warnf("Cloudflare sees you in %s (%s). If a VPN or proxy is running, turn it off: results would describe its network, not yours", t.Loc, t.ClientIP)
		}
		if t.Proto != "HTTP/2.0" {
			if e.cfg.RequireH2 {
				e.warnf("the edge negotiated %s (TLS ALPN %q) instead of HTTP/2, and --require-h2 is set: addresses doing the same will be rejected", t.Proto, t.ALPN)
			} else {
				e.obs.Logf("note: the edge negotiated %s (TLS ALPN %q), not HTTP/2; XHTTP works over it in packet-up mode. The PROTO column shows what each address negotiates", t.Proto, t.ALPN)
			}
		}
		return nil
	}
	return fmt.Errorf("Cloudflare addresses accept TLS for %q, but HTTPS requests through them fail (%s). Try another --sni",
		e.cfg.SNI, errText(lastErr))
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func addrList(ips []netip.Addr) string {
	parts := make([]string, len(ips))
	for i, ip := range ips {
		parts[i] = ip.String()
	}
	return strings.Join(parts, ", ")
}
