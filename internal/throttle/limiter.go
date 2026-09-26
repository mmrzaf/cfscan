// Package throttle bounds how many probes are in flight and adapts that bound
// to what the network tolerates.
package throttle

import (
	"container/list"
	"context"
	"sync"
)

// Limiter is a counting semaphore whose capacity can change at run time.
// Waiters are served in FIFO order.
type Limiter struct {
	mu      sync.Mutex
	limit   int
	inUse   int
	waiters list.List // of chan struct{}
}

// NewLimiter returns a limiter with the given capacity (at least 1).
func NewLimiter(limit int) *Limiter {
	return &Limiter{limit: max(limit, 1)}
}

// Acquire blocks until a slot is free or ctx is done.
func (l *Limiter) Acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	if l.inUse < l.limit && l.waiters.Len() == 0 {
		l.inUse++
		l.mu.Unlock()
		return nil
	}
	ch := make(chan struct{})
	el := l.waiters.PushBack(ch)
	l.mu.Unlock()

	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		l.mu.Lock()
		select {
		case <-ch:
			// Granted while we were giving up: hand the slot on.
			l.inUse--
			l.grantLocked()
		default:
			l.waiters.Remove(el)
		}
		l.mu.Unlock()
		return ctx.Err()
	}
}

// Release frees a slot obtained with Acquire.
func (l *Limiter) Release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.inUse <= 0 {
		panic("throttle: Release without Acquire")
	}
	l.inUse--
	l.grantLocked()
}

// SetLimit changes the capacity (at least 1). Lowering it never interrupts
// holders; it only delays new grants until usage drops below the new limit.
func (l *Limiter) SetLimit(n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.limit = max(n, 1)
	l.grantLocked()
}

// Limit returns the current capacity.
func (l *Limiter) Limit() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.limit
}

// InUse returns the number of held slots.
func (l *Limiter) InUse() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.inUse
}

func (l *Limiter) grantLocked() {
	for l.inUse < l.limit && l.waiters.Len() > 0 {
		el := l.waiters.Front()
		l.waiters.Remove(el)
		l.inUse++
		close(el.Value.(chan struct{}))
	}
}
