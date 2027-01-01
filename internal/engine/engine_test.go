package engine_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cfscan/internal/config"
	"cfscan/internal/engine"
	"cfscan/internal/probe"
	"cfscan/internal/ranges"
	"cfscan/internal/testutil/fakecf"
)

// world is a small fake Internet:
//
//	10.1.0.0/22  good, FRA, 25ms; 10.1.1.77 is the single best address (2ms)
//	10.2.0.0/22  working but slow, AMS, 80ms
//	10.3.0.0/22  blackholed (filtered)
//	10.4.0.0/23  reset by DPI during TLS
//	10.5.0.0/24  a middlebox with the wrong certificate
//	10.6.0.0/24  fast, but HTTP/1.1 only
//	10.7.0.0/24  fastest of all, but kills connections after 50ms
type world struct {
	ca    *fakecf.CA
	fra   *fakecf.Edge
	ams   *fakecf.Edge
	net   *fakecf.Network
	space *ranges.Space
}

var best = netip.MustParseAddr("10.1.1.77")

func newWorld(t *testing.T) *world {
	t.Helper()
	ca := fakecf.NewCA(t)
	w := &world{
		ca:  ca,
		fra: fakecf.NewEdge(t, ca, "FRA"),
		ams: fakecf.NewEdge(t, ca, "AMS"),
	}
	h1 := fakecf.NewEdge(t, ca, "IST", fakecf.HTTP1Only())
	bad := fakecf.NewEdge(t, ca, "EVL", fakecf.BadCert())
	in := func(cidr string, ip netip.Addr) bool { return netip.MustParsePrefix(cidr).Contains(ip) }
	w.net = fakecf.NewNetwork(func(ip netip.Addr) fakecf.Behavior {
		switch {
		case ip == best:
			return fakecf.Behavior{Edge: w.fra, Latency: 2 * time.Millisecond}
		case in("10.1.0.0/22", ip):
			return fakecf.Behavior{Edge: w.fra, Latency: 25 * time.Millisecond}
		case in("10.2.0.0/22", ip):
			return fakecf.Behavior{Edge: w.ams, Latency: 80 * time.Millisecond}
		case in("10.3.0.0/22", ip):
			return fakecf.Behavior{Blackhole: true}
		case in("10.4.0.0/23", ip):
			return fakecf.Behavior{Edge: w.fra, Reset: true}
		case in("10.5.0.0/24", ip):
			return fakecf.Behavior{Edge: bad}
		case in("10.6.0.0/24", ip):
			return fakecf.Behavior{Edge: h1, Latency: 3 * time.Millisecond}
		case in("10.7.0.0/24", ip):
			return fakecf.Behavior{Edge: w.fra, Latency: time.Millisecond, DropAfter: 50 * time.Millisecond}
		}
		return fakecf.Behavior{}
	})
	ps, err := ranges.ParseList("10.1.0.0/22 10.2.0.0/22 10.3.0.0/22 10.4.0.0/23 10.5.0.0/24 10.6.0.0/24 10.7.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if w.space, err = ranges.NewSpace(ps, nil); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) config(mode config.Mode) config.Config {
	c := config.Default(mode)
	c.SNI = fakecf.EdgeHost
	c.SpeedHost = fakecf.SpeedHost
	// Client and fake edges share the test machine's CPUs; keep load modest
	// so scheduling noise stays well below the latency gaps being tested.
	c.Concurrency = 24
	c.MinConcurrency = 4
	c.Timeout = 300 * time.Millisecond
	c.MinTimeout = 200 * time.Millisecond
	c.CanaryInterval = 20 * time.Millisecond
	c.Rounds = 3
	c.RoundInterval = 10 * time.Millisecond
	c.Hold = 150 * time.Millisecond
	c.DownBytes = 64 << 10
	c.UpBytes = 32 << 10
	c.SpeedTimeout = 2 * time.Second
	c.Top = 4
	c.Seed = 7
	c.RequireH2 = true // the world has an HTTP/1-only range that must lose
	switch mode {
	case config.Smart:
		c.ConfirmBlocks = 12
		c.ConfirmIPs = 2
		c.DeepBlocks = 6
		c.DeepVerify = 6
		c.BlocksPer16 = 0
		c.Finalists = 10
	case config.Quick:
		c.SampleBlocks = 6
		c.ExpandBlocks = 4
		c.ConfirmBlocks = 8
		c.DeepBlocks = 5
		c.DeepHosts = 0
		c.BlocksPer16 = 0
		c.Finalists = 10
	case config.Full:
		c.VerifyIPs = 60
		c.Finalists = 10
	}
	return c
}

func (w *world) engine(t *testing.T, c config.Config, obs engine.Observer) *engine.Engine {
	t.Helper()
	p, err := probe.New(probe.Config{SNI: c.SNI, RootCAs: w.ca.Pool, Dialer: w.net})
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(c, w.space, p, obs)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func ctxT(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func checkResult(t *testing.T, r *engine.Result, top int) {
	t.Helper()
	if len(r.Best) == 0 {
		t.Fatalf("no results; finalists: %+v", r.Finalists)
	}
	if r.Best[0].IP != best {
		t.Errorf("best = %s, want %s (all: %v)", r.Best[0].IP, best, ips(r.Best))
		for _, f := range r.Finalists {
			t.Logf("finalist %s rtt=%v loss=%.2f hold=%q rejected=%q score=%.1f", f.IP, f.RTT, f.Loss, f.Hold, f.Rejected, f.Score)
		}
	}
	good := netip.MustParsePrefix("10.1.0.0/22")
	per24 := map[netip.Prefix]int{}
	for _, f := range r.Best {
		if !good.Contains(f.IP) {
			t.Errorf("recommended %s from outside the good range (rejected=%q)", f.IP, f.Rejected)
		}
		p, _ := f.IP.Prefix(24)
		per24[p]++
		if per24[p] > 2 {
			t.Errorf("more than two recommendations from %s", p)
		}
		if f.Colo != "FRA" || f.Rounds == 0 || f.Hold != "ok" || f.Proto != "HTTP/2.0" {
			t.Errorf("incomplete evaluation for %s: %+v", f.IP, f)
		}
		if f.Down <= 0 || f.Up <= 0 {
			t.Errorf("no bandwidth for %s: down=%v up=%v", f.IP, f.Down, f.Up)
		}
	}
	if len(r.Best) > top {
		t.Errorf("%d results, want at most %d", len(r.Best), top)
	}
	if r.Network.Location != "IR" || r.Network.ClientIP == "" {
		t.Errorf("network not identified: %+v", r.Network)
	}
	for _, f := range r.Finalists {
		if netip.MustParsePrefix("10.7.0.0/24").Contains(f.IP) && f.Rejected == "" {
			t.Errorf("%s drops connections but was not rejected", f.IP)
		}
	}
}

func ips(fs []engine.Finalist) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.IP.String())
	}
	return out
}

func TestSmartScan(t *testing.T) {
	w := newWorld(t)
	c := w.config(config.Smart)
	r, err := w.engine(t, c, nil).Scan(ctxT(t, 60*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	checkResult(t, r, c.Top)
	if r.Partial {
		t.Error("complete scan marked partial")
	}
	stages := map[string]bool{}
	for _, s := range r.Stages {
		stages[s.Name] = true
	}
	for _, s := range []string{"bootstrap", "sweep", "confirm", "deep", "verify"} {
		if !stages[s] {
			t.Errorf("stage %q missing: %+v", s, r.Stages)
		}
	}
	var sawReset, sawCert bool
	for _, s := range r.Stages {
		sawReset = sawReset || s.Failures["tls"] > 0
		sawCert = sawCert || s.Failures["cert"] > 0
	}
	if !sawReset || !sawCert {
		t.Errorf("failure kinds not recorded: %+v", r.Stages)
	}
	if len(r.Ranges) != 7 {
		t.Fatalf("ranges = %d, want 7", len(r.Ranges))
	}
	for _, rs := range r.Ranges {
		switch rs.Prefix.String() {
		case "10.1.0.0/22":
			if rs.BlocksOK != 4 || rs.Best != best {
				t.Errorf("good range summary wrong: %+v", rs)
			}
		case "10.3.0.0/22":
			if rs.OK != 0 || rs.BlocksProbed != 4 {
				t.Errorf("blackholed range summary wrong: %+v", rs)
			}
		}
	}
}

func TestQuickScan(t *testing.T) {
	w := newWorld(t)
	c := w.config(config.Quick)
	r, err := w.engine(t, c, nil).Scan(ctxT(t, 60*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Best) == 0 {
		t.Fatal("no results")
	}
	for _, f := range r.Best {
		if !netip.MustParsePrefix("10.1.0.0/22").Contains(f.IP) && !netip.MustParsePrefix("10.2.0.0/22").Contains(f.IP) {
			t.Errorf("recommended unusable address %s", f.IP)
		}
	}
}

func TestFullScan(t *testing.T) {
	if testing.Short() {
		t.Skip("full scan probes every address")
	}
	w := newWorld(t)
	c := w.config(config.Full)
	r, err := w.engine(t, c, nil).Scan(ctxT(t, 120*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	checkResult(t, r, c.Top)
	var sweep engine.StageStat
	for _, s := range r.Stages {
		if s.Name == "sweep" {
			sweep = s
		}
	}
	if sweep.Probed != w.space.NumHosts() {
		t.Errorf("full sweep probed %d of %d addresses", sweep.Probed, w.space.NumHosts())
	}
}

func TestTestMode(t *testing.T) {
	w := newWorld(t)
	c := w.config(config.Test)
	targets := []netip.Addr{
		best,
		netip.MustParseAddr("10.1.2.3"),
		netip.MustParseAddr("10.2.0.9"),
		netip.MustParseAddr("10.3.0.1"), // blackholed
		netip.MustParseAddr("10.6.0.1"), // HTTP/1 only
	}
	r, err := w.engine(t, c, nil).Test(ctxT(t, 60*time.Second), targets)
	if err != nil {
		t.Fatal(err)
	}
	got := ips(r.Best)
	if len(got) != 3 || got[0] != best.String() || got[2] != "10.2.0.9" {
		t.Fatalf("best = %v, want [%s 10.1.2.3 10.2.0.9]", got, best)
	}
	if r.Ranges != nil {
		t.Error("test mode should not report range statistics")
	}
}

func TestOriginCheck(t *testing.T) {
	w := newWorld(t)
	w.fra.OriginDelay = 5 * time.Millisecond
	c := w.config(config.Test)
	c.Origin, _ = url.Parse("https://" + fakecf.OriginHost + "/xhttp")
	r, err := w.engine(t, c, nil).Test(ctxT(t, 60*time.Second), []netip.Addr{best, netip.MustParseAddr("10.1.0.5")})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Best {
		if f.Origin < 5*time.Millisecond {
			t.Errorf("%s: origin TTFB %v does not include origin delay", f.IP, f.Origin)
		}
	}
}

func TestOriginFailingEverywhereIsIgnored(t *testing.T) {
	w := newWorld(t)
	w.fra.OriginStatus = 522
	c := w.config(config.Test)
	c.Origin, _ = url.Parse("https://" + fakecf.OriginHost + "/")
	r, err := w.engine(t, c, nil).Test(ctxT(t, 60*time.Second), []netip.Addr{best})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Best) != 1 || len(r.Warnings) == 0 || !strings.Contains(strings.Join(r.Warnings, " "), "origin") {
		t.Fatalf("best=%v warnings=%v", ips(r.Best), r.Warnings)
	}
}

func TestSpeedFailingEverywhereIsIgnored(t *testing.T) {
	w := newWorld(t)
	c := w.config(config.Test)
	c.SpeedHost = "unknown.test" // not on the certificate: every speed test fails
	r, err := w.engine(t, c, nil).Test(ctxT(t, 60*time.Second), []netip.Addr{best, netip.MustParseAddr("10.1.0.5")})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Best) != 2 {
		t.Fatalf("best = %v", ips(r.Best))
	}
	if r.Best[0].Down != -1 || len(r.Warnings) == 0 {
		t.Fatalf("speed failure not handled: %+v warnings=%v", r.Best[0], r.Warnings)
	}
}

func TestNothingReachable(t *testing.T) {
	w := newWorld(t)
	w.net.SetRoute(func(netip.Addr) fakecf.Behavior { return fakecf.Behavior{} })
	_, err := w.engine(t, w.config(config.Smart), nil).Scan(ctxT(t, 30*time.Second))
	if err == nil || !strings.Contains(err.Error(), "no Cloudflare address answered") {
		t.Fatalf("err = %v", err)
	}
}

// outageObserver cuts the whole uplink for a while when a stage starts.
type outageObserver struct {
	net   *fakecf.Network
	stage string
	d     time.Duration
	once  sync.Once
	logs  atomic.Int64
}

func (o *outageObserver) Stage(name string, _ int) {
	if name == o.stage {
		o.once.Do(func() {
			o.net.SetOutage(true)
			time.AfterFunc(o.d, func() { o.net.SetOutage(false) })
		})
	}
}
func (o *outageObserver) Advance(bool)        {}
func (o *outageObserver) Status(int, bool)    {}
func (o *outageObserver) Logf(string, ...any) { o.logs.Add(1) }

func TestOutageDuringSweepLosesNothing(t *testing.T) {
	w := newWorld(t)
	c := w.config(config.Smart)
	obs := &outageObserver{net: w.net, stage: "sweep", d: 250 * time.Millisecond}
	r, err := w.engine(t, c, obs).Scan(ctxT(t, 60*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if r.Hiccups == 0 {
		t.Error("outage was not noticed")
	}
	for _, rs := range r.Ranges {
		if rs.Prefix.String() == "10.1.0.0/22" && rs.BlocksOK != 4 {
			t.Errorf("good blocks lost to the outage: %+v", rs)
		}
		if rs.Prefix.String() == "10.2.0.0/22" && rs.BlocksOK != 4 {
			t.Errorf("slow blocks lost to the outage: %+v", rs)
		}
	}
	checkResult(t, r, c.Top)
}

func TestOutageDuringFinals(t *testing.T) {
	w := newWorld(t)
	c := w.config(config.Test)
	c.Rounds = 4
	obs := &outageObserver{net: w.net, stage: "finals", d: 200 * time.Millisecond}
	r, err := w.engine(t, c, obs).Test(ctxT(t, 60*time.Second), []netip.Addr{best, netip.MustParseAddr("10.1.0.5")})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Best {
		if f.Loss != 0 || f.Rounds != 4 {
			t.Errorf("%s: loss %.2f over %d rounds; the outage leaked into the results", f.IP, f.Loss, f.Rounds)
		}
	}
	if len(r.Best) != 2 {
		t.Fatalf("best = %v, finalists = %+v", ips(r.Best), r.Finalists)
	}
}

func TestInterruptReturnsPartialResult(t *testing.T) {
	w := newWorld(t)
	c := w.config(config.Smart)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	obs := &cancelObserver{stage: "deep", cancel: cancel}
	r, err := w.engine(t, c, obs).Scan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Partial || len(r.Best) == 0 {
		t.Fatalf("partial=%v best=%v", r.Partial, ips(r.Best))
	}
}

type cancelObserver struct {
	stage  string
	cancel func()
}

func (o *cancelObserver) Stage(name string, _ int) {
	if name == o.stage {
		o.cancel()
	}
}
func (o *cancelObserver) Advance(bool)        {}
func (o *cancelObserver) Status(int, bool)    {}
func (o *cancelObserver) Logf(string, ...any) {}

func TestNewValidatesConfig(t *testing.T) {
	w := newWorld(t)
	c := w.config(config.Smart)
	c.Rounds = 0
	p, _ := probe.New(probe.Config{SNI: c.SNI})
	if _, err := engine.New(c, w.space, p, nil); err == nil {
		t.Fatal("invalid config accepted")
	}
}

func TestDeterministicWithSeed(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	w := newWorld(t)
	c := w.config(config.Quick)
	c.Speed = false
	c.Hold = 0
	run := func() string {
		r, err := w.engine(t, c, nil).Scan(ctxT(t, 60*time.Second))
		if err != nil && !errors.Is(err, engine.ErrNothingPassed) {
			t.Fatal(err)
		}
		var b strings.Builder
		for _, s := range r.Stages {
			if s.Name == "sweep" || s.Name == "expand" {
				fmt.Fprintf(&b, "%s:%d ", s.Name, s.Probed)
			}
		}
		return b.String()
	}
	if a, b := run(), run(); a != b {
		t.Errorf("same seed, different sampling: %q vs %q", a, b)
	}
}

func TestHTTP1AcceptedByDefault(t *testing.T) {
	w := newWorld(t)
	c := w.config(config.Test)
	c.RequireH2 = false
	h1 := netip.MustParseAddr("10.6.0.1")
	r, err := w.engine(t, c, nil).Test(ctxT(t, 60*time.Second), []netip.Addr{h1, best})
	if err != nil {
		t.Fatal(err)
	}
	protos := map[netip.Addr]string{}
	for _, f := range r.Best {
		protos[f.IP] = f.Proto
	}
	if protos[h1] != "HTTP/1.1" || protos[best] != "HTTP/2.0" {
		t.Fatalf("protocols = %v; want the HTTP/1-only address accepted and labelled", protos)
	}
}

// countingCanceler cancels after n items of a stage have finished.
type countingCanceler struct {
	stage  string
	n      int64
	cancel func()
	cur    atomic.Value
	done   atomic.Int64
}

func (o *countingCanceler) Stage(name string, _ int) { o.cur.Store(name) }
func (o *countingCanceler) Advance(bool) {
	if o.cur.Load() == o.stage && o.done.Add(1) == o.n {
		o.cancel()
	}
}
func (o *countingCanceler) Status(int, bool)    {}
func (o *countingCanceler) Logf(string, ...any) {}

// Like the report from a real network: a full scan interrupted mid-sweep
// must count the failures it saw and name a best address for every range
// that had working addresses.
func TestInterruptedFullScanStats(t *testing.T) {
	w := newWorld(t)
	c := w.config(config.Full)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	obs := &countingCanceler{stage: "sweep", n: 2500, cancel: cancel}
	r, err := w.engine(t, c, obs).Scan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Partial {
		t.Fatal("not marked partial")
	}
	var sweep engine.StageStat
	for _, s := range r.Stages {
		if s.Name == "sweep" {
			sweep = s
		}
	}
	if sweep.Failures["timeout"] == 0 {
		t.Errorf("interrupted sweep dropped its timeouts: %+v", sweep)
	}
	for _, rs := range r.Ranges {
		if rs.Prefix.String() == "10.3.0.0/22" && rs.Probed == 0 {
			t.Errorf("blackholed range shows as never probed: %+v", rs)
		}
		if rs.OK > 0 && !rs.Best.IsValid() {
			t.Errorf("range %s has %d working addresses but no best", rs.Prefix, rs.OK)
		}
	}
}

// A mobile-like uplink: past 12 simultaneous connection attempts, each extra
// one adds 5ms to everyone. Real scans on Iranian mobile networks showed the
// failure mode: the burst inflated the baseline, the controller kept
// regrowing to the ceiling, and the scan paused dozens of times. The
// scanner must notice the congestion, back off, and settle well below the
// configured ceiling without pausing over and over.
func TestCongestedUplinkSettles(t *testing.T) {
	w := newWorld(t)
	w.net.SetCongestion(12, 5*time.Millisecond)
	c := w.config(config.Smart)
	c.Concurrency = 64
	c.MinConcurrency = 4
	r, err := w.engine(t, c, nil).Scan(ctxT(t, 120*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if r.Congestion == 0 {
		t.Error("congestion was never detected")
	}
	if r.Concurrency >= 64 {
		t.Errorf("concurrency settled at %d, want well below the ceiling of 64", r.Concurrency)
	}
	if r.Baseline > 60*time.Millisecond {
		t.Errorf("baseline %v was measured under the bootstrap burst, not quietly", r.Baseline)
	}
	if len(r.Best) == 0 {
		t.Fatal("no results")
	}
	good := netip.MustParsePrefix("10.1.0.0/22")
	for _, f := range r.Best {
		if !good.Contains(f.IP) && !netip.MustParsePrefix("10.2.0.0/22").Contains(f.IP) {
			t.Errorf("recommended %s from an unusable range", f.IP)
		}
	}
	t.Logf("settled at %d, %d congestion signals, %d hiccups, baseline %v, %v", r.Concurrency, r.Congestion, r.Hiccups, r.Baseline, r.Elapsed)
}
