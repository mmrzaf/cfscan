package canary

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// fakeNet answers canary checks from a table that tests can change.
type fakeNet struct {
	mu   sync.Mutex
	down map[netip.Addr]bool
	rtt  map[netip.Addr]time.Duration
	all  bool // whole network down
}

func (f *fakeNet) check(ctx context.Context, ip netip.Addr) (time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.all || f.down[ip] {
		return 0, errors.New("timeout")
	}
	if d, ok := f.rtt[ip]; ok {
		return d, nil
	}
	return 50 * time.Millisecond, nil
}

func (f *fakeNet) set(fn func(f *fakeNet)) {
	f.mu.Lock()
	fn(f)
	f.mu.Unlock()
}

func cands(n int) []Candidate {
	out := make([]Candidate, n)
	for i := range out {
		out[i] = Candidate{IP: netip.AddrFrom4([4]byte{104, 16, byte(i), 1}), RTT: 50 * time.Millisecond}
	}
	return out
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }
func (c *clock) add(d time.Duration) time.Time {
	c.t = c.t.Add(d)
	return c.t
}

func newTest(n int) (*Monitor, *fakeNet, *clock) {
	f := &fakeNet{down: map[netip.Addr]bool{}, rtt: map[netip.Addr]time.Duration{}}
	c := &clock{t: time.Unix(1000, 0)}
	m := New(Config{Size: 3}, f.check, cands(n))
	m.now = c.now
	m.lastGood = c.t
	return m, f, c
}

func TestEmptyMonitorIsHealthy(t *testing.T) {
	m := New(Config{}, nil, nil)
	m.Tick(context.Background())
	if !m.Healthy() || m.DegradedDuring(time.Time{}, time.Now()) {
		t.Fatal("empty monitor should always be healthy")
	}
	if err := m.WaitHealthy(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestOutageAndRecovery(t *testing.T) {
	m, f, c := newTest(3)
	ctx := context.Background()
	var events []EventKind
	m.OnEvent(func(ev Event) { events = append(events, ev.Kind) })

	c.add(time.Second)
	lastGood := c.t
	m.Tick(ctx)
	if !m.Healthy() {
		t.Fatal("healthy network reported degraded")
	}

	f.set(func(f *fakeNet) { f.all = true })
	c.add(2 * time.Second)
	m.Tick(ctx)
	if m.Healthy() {
		t.Fatal("outage not detected")
	}
	// A probe that failed between the last good check and detection is covered.
	if !m.DegradedDuring(lastGood.Add(500*time.Millisecond), lastGood.Add(600*time.Millisecond)) {
		t.Error("window does not reach back to the last good check")
	}
	if m.DegradedDuring(lastGood.Add(-time.Second), lastGood.Add(-500*time.Millisecond)) {
		t.Error("window reaches too far back")
	}

	ctxWait, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	if err := m.WaitHealthy(ctxWait); err == nil {
		t.Error("WaitHealthy returned while degraded")
	}

	f.set(func(f *fakeNet) { f.all = false })
	c.add(2 * time.Second)
	m.Tick(ctx)
	if m.Healthy() {
		t.Fatal("recovered after a single good check; want Recover=2")
	}
	c.add(2 * time.Second)
	recovered := c.t
	m.Tick(ctx)
	if !m.Healthy() {
		t.Fatal("did not recover")
	}
	if err := m.WaitHealthy(ctx); err != nil {
		t.Fatal(err)
	}
	if m.DegradedDuring(recovered.Add(time.Millisecond), recovered.Add(time.Second)) {
		t.Error("window extends past recovery")
	}
	if !m.DegradedDuring(recovered.Add(-time.Second), recovered.Add(time.Second)) {
		t.Error("probe overlapping the window not reported")
	}
	if len(events) != 2 || events[0] != Degraded || events[1] != Recovered {
		t.Errorf("events = %v, want [Degraded Recovered]", events)
	}
}

func TestSlowdownIsDegraded(t *testing.T) {
	m, f, _ := newTest(3)
	f.set(func(f *fakeNet) {
		for _, c := range cands(3) {
			f.rtt[c.IP] = time.Second
		}
	})
	m.Tick(context.Background())
	if m.Healthy() {
		t.Fatal("20x latency inflation not treated as degraded")
	}
}

func TestMinorSlowdownIsFine(t *testing.T) {
	m, f, _ := newTest(3)
	f.set(func(f *fakeNet) {
		for _, c := range cands(3) {
			f.rtt[c.IP] = 120 * time.Millisecond
		}
	})
	m.Tick(context.Background())
	if !m.Healthy() {
		t.Fatal("small latency change treated as degraded")
	}
}

func TestSingleCanaryFailureIsReplaced(t *testing.T) {
	m, f, _ := newTest(6)
	bad := cands(6)[0].IP
	f.set(func(f *fakeNet) { f.down[bad] = true })
	for range 3 {
		m.Tick(context.Background())
		if !m.Healthy() {
			t.Fatal("one failing canary out of three degraded the network")
		}
	}
	for _, ip := range m.Canaries() {
		if ip == bad {
			t.Fatal("persistently failing canary was not replaced")
		}
	}
}

func TestDeadCanariesAreRescuedBySpares(t *testing.T) {
	m, f, _ := newTest(6)
	f.set(func(f *fakeNet) {
		for _, c := range cands(3) {
			f.down[c.IP] = true // all active canaries got blocked, network is fine
		}
	})
	m.Tick(context.Background())
	if !m.Healthy() {
		t.Fatal("blocked canaries mistaken for a network outage")
	}
	for _, ip := range m.Canaries() {
		for _, c := range cands(3) {
			if ip == c.IP {
				t.Fatalf("dead canary %s still active", ip)
			}
		}
	}
}

func TestWindowsArePruned(t *testing.T) {
	m, f, c := newTest(3)
	ctx := context.Background()
	f.set(func(f *fakeNet) { f.all = true })
	m.Tick(ctx)
	f.set(func(f *fakeNet) { f.all = false })
	m.Tick(ctx)
	m.Tick(ctx)
	if len(m.windows) != 1 {
		t.Fatalf("windows = %d, want 1", len(m.windows))
	}
	c.add(time.Hour)
	m.Tick(ctx)
	if len(m.windows) != 0 {
		t.Fatalf("old window not pruned")
	}
}

func TestRunAndPause(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	check := func(context.Context, netip.Addr) (time.Duration, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		return time.Millisecond, nil
	}
	m := New(Config{Size: 1, Interval: 5 * time.Millisecond}, check, cands(1))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	time.Sleep(40 * time.Millisecond)
	m.Pause()
	time.Sleep(10 * time.Millisecond)
	mu.Lock()
	before := calls
	mu.Unlock()
	time.Sleep(40 * time.Millisecond)
	mu.Lock()
	after := calls
	mu.Unlock()
	cancel()
	<-done
	if before == 0 {
		t.Fatal("monitor never ran")
	}
	if after != before {
		t.Fatalf("checks continued while paused (%d -> %d)", before, after)
	}
}

func TestSparesAreNotDuplicated(t *testing.T) {
	m, f, _ := newTest(6)
	f.set(func(f *fakeNet) { f.down[cands(3)[0].IP] = true; f.down[cands(3)[1].IP] = true })
	m.Tick(context.Background())
	seen := map[netip.Addr]bool{}
	for _, ip := range m.Canaries() {
		seen[ip] = true
	}
	for _, s := range m.spare {
		if seen[s.IP] {
			t.Fatalf("%s is both active and spare", s.IP)
		}
	}
	if len(m.Canaries())+len(m.spare) != 4 {
		t.Fatalf("active+spare = %d, want 4 (two dead canaries dropped)", len(m.Canaries())+len(m.spare))
	}
}

func TestSparesSurviveRealOutage(t *testing.T) {
	m, f, _ := newTest(6)
	f.set(func(f *fakeNet) { f.all = true })
	m.Tick(context.Background())
	if len(m.spare) != 3 {
		t.Fatalf("spares = %d after an outage, want 3", len(m.spare))
	}
}

func TestSettle(t *testing.T) {
	m, _, c := newTest(3)
	ctx := context.Background()
	t0 := c.t
	done := make(chan error, 1)
	go func() { done <- m.Settle(ctx, t0) }()
	select {
	case <-done:
		t.Fatal("Settle returned before any check started after t")
	case <-time.After(20 * time.Millisecond):
	}
	c.add(time.Second)
	m.Tick(ctx)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Settle did not return after a later check")
	}
	// Already settled: returns immediately.
	if err := m.Settle(ctx, t0); err != nil {
		t.Fatal(err)
	}
	// Paused or empty monitors never block.
	m.Pause()
	if err := m.Settle(ctx, c.t.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := New(Config{}, nil, nil).Settle(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	m.Resume()
	if err := m.Settle(cctx, c.t.Add(time.Hour)); err == nil {
		t.Fatal("Settle ignored cancellation")
	}
}

// flakyNet fails every check until a given number of calls has been made.
type flakyNet struct {
	mu    sync.Mutex
	calls int
	until int
}

func (f *flakyNet) check(context.Context, netip.Addr) (time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.calls <= f.until {
		return 0, errors.New("timeout")
	}
	return 50 * time.Millisecond, nil
}

func TestBlipIsRecordedWithoutPausing(t *testing.T) {
	f := &flakyNet{until: 3} // the three canaries fail once, then all is well
	c := &clock{t: time.Unix(1000, 0)}
	m := New(Config{Size: 3}, f.check, cands(6))
	m.now = c.now
	m.lastGood = c.t
	var events []EventKind
	m.OnEvent(func(ev Event) { events = append(events, ev.Kind) })

	before := c.t
	c.add(time.Second)
	m.Tick(context.Background())
	if !m.Healthy() {
		t.Fatal("a blip that is already over should not pause scanning")
	}
	if !m.DegradedDuring(before.Add(100*time.Millisecond), before.Add(200*time.Millisecond)) {
		t.Fatal("blip window not recorded")
	}
	if len(events) != 1 || events[0] != Blip {
		t.Fatalf("events = %v, want [Blip]", events)
	}
	for _, ip := range m.Canaries() {
		found := false
		for _, c := range cands(3) {
			found = found || c.IP == ip
		}
		if !found {
			t.Fatalf("canaries replaced after a network blip: %v", m.Canaries())
		}
	}
}

func TestCongestion(t *testing.T) {
	m, f, c := newTest(3) // baseline 50ms
	var got []Event
	m.OnEvent(func(ev Event) { got = append(got, ev) })
	setAll := func(d time.Duration) {
		f.set(func(f *fakeNet) {
			for _, cd := range cands(3) {
				f.rtt[cd.IP] = d
			}
		})
	}
	// 2.4x slower but answering: congested, not degraded.
	setAll(120 * time.Millisecond)
	c.add(time.Second)
	m.Tick(context.Background())
	// Mildly slower: fine.
	setAll(60 * time.Millisecond)
	c.add(time.Second)
	m.Tick(context.Background())
	if !m.Healthy() {
		t.Fatal("congestion must not pause probing")
	}
	var congested []Event
	for _, ev := range got {
		if ev.Kind == Congested {
			congested = append(congested, ev)
		} else {
			t.Errorf("unexpected event %v", ev.Kind)
		}
	}
	if len(congested) != 1 || congested[0].Latency != 120*time.Millisecond || congested[0].Baseline != 50*time.Millisecond {
		t.Fatalf("congested events = %+v", congested)
	}
}

func TestBaselineDoesNotFollowLoad(t *testing.T) {
	m, f, c := newTest(3) // baseline 50ms
	for range 20 {
		f.set(func(f *fakeNet) {
			for _, cd := range cands(3) {
				f.rtt[cd.IP] = 90 * time.Millisecond // persistent 1.8x inflation
			}
		})
		c.add(time.Second)
		m.Tick(context.Background())
	}
	if b := m.Baseline(); b > 60*time.Millisecond {
		t.Fatalf("baseline crept up to %v under persistent load", b)
	}
	f.set(func(f *fakeNet) {
		for _, cd := range cands(3) {
			f.rtt[cd.IP] = 30 * time.Millisecond
		}
	})
	c.add(time.Second)
	m.Tick(context.Background())
	if b := m.Baseline(); b >= 50*time.Millisecond {
		t.Fatalf("baseline did not follow a faster network down: %v", b)
	}
}
