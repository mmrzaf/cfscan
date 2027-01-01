package throttle

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLimiterBoundsConcurrency(t *testing.T) {
	l := NewLimiter(3)
	var cur, peak atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := l.Acquire(context.Background()); err != nil {
				t.Error(err)
				return
			}
			n := cur.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(time.Millisecond)
			cur.Add(-1)
			l.Release()
		}()
	}
	wg.Wait()
	if p := peak.Load(); p > 3 || p < 1 {
		t.Fatalf("peak concurrency %d, want 1..3", p)
	}
	if l.InUse() != 0 {
		t.Fatalf("in use %d after all released", l.InUse())
	}
}

func TestLimiterSetLimitWakesWaiters(t *testing.T) {
	l := NewLimiter(1)
	if err := l.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		if err := l.Acquire(context.Background()); err == nil {
			close(done)
		}
	}()
	select {
	case <-done:
		t.Fatal("acquired beyond the limit")
	case <-time.After(20 * time.Millisecond):
	}
	l.SetLimit(2)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("raising the limit did not wake the waiter")
	}
	if l.InUse() != 2 {
		t.Fatalf("in use %d, want 2", l.InUse())
	}
}

func TestLimiterCancel(t *testing.T) {
	l := NewLimiter(1)
	_ = l.Acquire(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := l.Acquire(ctx); err == nil {
		t.Fatal("acquire succeeded past the limit")
	}
	l.Release()
	// The canceled waiter must not hold the slot.
	if err := l.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.InUse() != 1 {
		t.Fatalf("in use %d, want 1", l.InUse())
	}
}

func TestLimiterCancelRaceNeverLeaks(t *testing.T) {
	l := NewLimiter(2)
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(i%5)*time.Microsecond)
			defer cancel()
			if l.Acquire(ctx) == nil {
				l.Release()
			}
		}()
	}
	wg.Wait()
	if l.InUse() != 0 {
		t.Fatalf("leaked %d slots", l.InUse())
	}
}

func TestReleaseWithoutAcquirePanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic")
		}
	}()
	NewLimiter(1).Release()
}

func TestAIMD(t *testing.T) {
	now := time.Unix(0, 0)
	l := NewLimiter(8)
	a := NewAIMD(l, 4, 20, 4, time.Second)
	a.now = func() time.Time { return now }

	if got := a.Increase(); got != 12 {
		t.Fatalf("increase -> %d, want 12", got)
	}
	a.Increase()
	a.Increase()
	if got := a.Increase(); got != 20 {
		t.Fatalf("capped increase -> %d, want 20", got)
	}
	if got, changed := a.Decrease(); got != 10 || !changed {
		t.Fatalf("decrease -> %d %v, want 10 true", got, changed)
	}
	if got, changed := a.Decrease(); got != 10 || changed {
		t.Fatalf("decrease during cooldown -> %d %v, want 10 false", got, changed)
	}
	if got := a.Increase(); got != 10 {
		t.Fatalf("increase during cooldown -> %d, want 10", got)
	}
	now = now.Add(2 * time.Second)
	a.Decrease()
	now = now.Add(2 * time.Second)
	if got, _ := a.Decrease(); got != 4 {
		t.Fatalf("floor -> %d, want 4", got)
	}
	if l.Limit() != 4 {
		t.Fatalf("limiter not updated: %d", l.Limit())
	}
}

func TestAIMDSlowsNearCeiling(t *testing.T) {
	now := time.Unix(0, 0)
	l := NewLimiter(20)
	a := NewAIMD(l, 2, 100, 4, time.Second)
	a.now = func() time.Time { return now }

	if got, _ := a.Backoff(0.5); got != 10 {
		t.Fatalf("backoff -> %d, want 10", got)
	}
	now = now.Add(2 * time.Second)
	seq := make([]int, 0, 4)
	for range 4 {
		seq = append(seq, a.Increase())
	}
	// Full steps below 3/4 of the ceiling (15), then one slot at a time.
	want := []int{14, 18, 19, 20}
	for i := range want {
		if seq[i] != want[i] {
			t.Fatalf("growth after backoff = %v, want %v", seq, want)
		}
	}
	if got, _ := a.Backoff(0.75); got != 15 || a.Cuts() != 2 {
		t.Fatalf("gentle backoff -> %d (cuts %d), want 15 (2)", got, a.Cuts())
	}
}
