package progress

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestPlainOutput(t *testing.T) {
	var buf syncBuf
	p := New(&buf, false, false, "smart")
	p.Start()
	p.Stage("sweep", 10)
	p.Advance(true)
	p.Logf("sweep done %d", 1)
	p.Stop()
	out := buf.String()
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\r") {
		t.Fatalf("control characters in plain output: %q", out)
	}
	if !strings.Contains(out, "] sweep done 1\n") {
		t.Fatalf("log line missing: %q", out)
	}
}

func TestQuietKeepsWarnings(t *testing.T) {
	var buf syncBuf
	p := New(&buf, true, true, "smart")
	p.Logf("chatter")
	p.Logf("warning: %s", "important")
	out := buf.String()
	if strings.Contains(out, "chatter") || !strings.Contains(out, "important") {
		t.Fatalf("quiet output = %q", out)
	}
}

func TestLiveStatusLine(t *testing.T) {
	var buf syncBuf
	p := New(&buf, true, false, "quick")
	p.Start()
	p.Stage("confirm", 4)
	p.Advance(true)
	p.Advance(false)
	p.Status(96, false)
	time.Sleep(3 * redraw)
	p.Stop()
	out := buf.String()
	for _, want := range []string{"quick", "confirm", "50%", "2/4", "ok 1", "conc 96", "net DOWN"} {
		if !strings.Contains(out, want) {
			t.Errorf("status line lacks %q: %q", want, out)
		}
	}
	if !strings.HasSuffix(out, clearLine) {
		t.Errorf("Stop did not clear the line: %q", out[max(0, len(out)-20):])
	}
}

func TestClock(t *testing.T) {
	cases := map[time.Duration]string{
		0:                             "00:00",
		61 * time.Second:              "01:01",
		time.Hour + 2*time.Minute + 3: "1:02:00",
	}
	for d, want := range cases {
		if got := clock(d); got != want {
			t.Errorf("clock(%v) = %q, want %q", d, got, want)
		}
	}
}
