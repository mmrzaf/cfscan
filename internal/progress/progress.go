// Package progress shows a running scan on stderr: a live status line on a
// terminal, or plain timestamped lines when output is redirected.
package progress

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	clearLine = "\r\x1b[2K"
	barWidth  = 18
	redraw    = 120 * time.Millisecond
)

var spinner = []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")

// Printer implements engine.Observer.
type Printer struct {
	w     io.Writer
	live  bool
	quiet bool
	label string
	start time.Time

	done    atomic.Int64
	ok      atomic.Int64
	limit   atomic.Int64
	healthy atomic.Bool

	mu         sync.Mutex
	stage      string
	total      int
	stageStart time.Time
	shown      bool // a status line is on screen
	frame      int

	stop chan struct{}
	wg   sync.WaitGroup
}

// New returns a printer writing to w. live redraws a status line (use it for
// terminals); quiet suppresses everything except warnings.
func New(w io.Writer, live, quiet bool, label string) *Printer {
	p := &Printer{w: w, live: live && !quiet, quiet: quiet, label: label, start: time.Now()}
	p.healthy.Store(true)
	return p
}

// Start begins redrawing the status line.
func (p *Printer) Start() {
	if !p.live {
		return
	}
	p.stop = make(chan struct{})
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		t := time.NewTicker(redraw)
		defer t.Stop()
		for {
			select {
			case <-p.stop:
				return
			case <-t.C:
				p.mu.Lock()
				p.draw()
				p.mu.Unlock()
			}
		}
	}()
}

// Stop stops redrawing and clears the status line.
func (p *Printer) Stop() {
	if p.stop != nil {
		close(p.stop)
		p.wg.Wait()
		p.stop = nil
	}
	p.mu.Lock()
	p.clear()
	p.mu.Unlock()
}

// Stage implements engine.Observer.
func (p *Printer) Stage(name string, total int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stage, p.total, p.stageStart = name, total, time.Now()
	p.done.Store(0)
	p.ok.Store(0)
}

// Advance implements engine.Observer.
func (p *Printer) Advance(ok bool) {
	p.done.Add(1)
	if ok {
		p.ok.Add(1)
	}
}

// Status implements engine.Observer.
func (p *Printer) Status(concurrency int, healthy bool) {
	p.limit.Store(int64(concurrency))
	p.healthy.Store(healthy)
}

// Logf implements engine.Observer.
func (p *Printer) Logf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if p.quiet && !strings.HasPrefix(msg, "warning:") {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clear()
	fmt.Fprintf(p.w, "[%s] %s\n", clock(time.Since(p.start)), msg)
	if p.live {
		p.draw()
	}
}

func (p *Printer) clear() {
	if p.shown {
		io.WriteString(p.w, clearLine)
		p.shown = false
	}
}

// draw renders the status line. Must hold p.mu.
func (p *Printer) draw() {
	if !p.live || p.stage == "" {
		return
	}
	done, ok := int(p.done.Load()), int(p.ok.Load())
	frac := 0.0
	if p.total > 0 {
		frac = min(float64(done)/float64(p.total), 1)
	}
	filled := int(frac * barWidth)
	bar := strings.Repeat("█", filled) + strings.Repeat("░", barWidth-filled)

	net := "net ok"
	if !p.healthy.Load() {
		net = "net DOWN, waiting"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s%c %s · %-12s %s %3.0f%%  %d/%d  ok %d",
		clearLine, spinner[p.frame%len(spinner)], p.label, p.stage, bar, frac*100, done, p.total, ok)
	if l := p.limit.Load(); l > 0 {
		fmt.Fprintf(&b, "  conc %d", l)
	}
	fmt.Fprintf(&b, "  %s  %s", net, clock(time.Since(p.start)))
	if eta := p.eta(done); eta > 0 {
		fmt.Fprintf(&b, "  eta %s", clock(eta))
	}
	p.frame++
	io.WriteString(p.w, b.String())
	p.shown = true
}

func (p *Printer) eta(done int) time.Duration {
	el := time.Since(p.stageStart)
	if done == 0 || p.total <= done || el < 2*time.Second {
		return 0
	}
	return time.Duration(float64(el) / float64(done) * float64(p.total-done))
}

func clock(d time.Duration) string {
	d = d.Round(time.Second)
	h, m, s := int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60
	if h > 0 {
		return fmt.Sprintf("%d:%02d:%02d", h, m, s)
	}
	return fmt.Sprintf("%02d:%02d", m, s)
}
