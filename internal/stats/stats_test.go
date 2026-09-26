package stats

import (
	"testing"
	"time"
)

func ms(v ...int) []time.Duration {
	out := make([]time.Duration, len(v))
	for i, x := range v {
		out[i] = time.Duration(x) * time.Millisecond
	}
	return out
}

func TestPercentile(t *testing.T) {
	xs := ms(50, 10, 40, 20, 30)
	cases := []struct {
		p    float64
		want time.Duration
	}{
		{0, 10 * time.Millisecond},
		{0.5, 30 * time.Millisecond},
		{1, 50 * time.Millisecond},
		{0.9, 46 * time.Millisecond},
		{0.25, 20 * time.Millisecond},
		{-1, 10 * time.Millisecond},
		{2, 50 * time.Millisecond},
	}
	for _, c := range cases {
		if got := Percentile(xs, c.p); got != c.want {
			t.Errorf("Percentile(%v) = %v, want %v", c.p, got, c.want)
		}
	}
	if xs[0] != 50*time.Millisecond {
		t.Error("Percentile modified its input")
	}
	if Percentile(nil, 0.5) != 0 {
		t.Error("empty percentile not zero")
	}
}

func TestMedianEven(t *testing.T) {
	if got := Median(ms(10, 20, 30, 40)); got != 25*time.Millisecond {
		t.Errorf("Median = %v, want 25ms", got)
	}
}

func TestJitter(t *testing.T) {
	if got := Jitter(ms(10, 20, 10, 20)); got != 10*time.Millisecond {
		t.Errorf("Jitter = %v, want 10ms", got)
	}
	if got := Jitter(ms(10, 10, 10)); got != 0 {
		t.Errorf("Jitter of constant = %v", got)
	}
	if Jitter(ms(5)) != 0 {
		t.Error("single sample jitter not zero")
	}
}

func TestMin(t *testing.T) {
	if got := Min(ms(30, 5, 9)); got != 5*time.Millisecond {
		t.Errorf("Min = %v", got)
	}
	if Min(nil) != 0 {
		t.Error("empty min not zero")
	}
}

func TestMode(t *testing.T) {
	v, u := Mode([]string{"FRA", "", "AMS", "FRA"})
	if v != "FRA" || u {
		t.Errorf("Mode = %q unanimous=%v", v, u)
	}
	v, u = Mode([]string{"FRA", "FRA", ""})
	if v != "FRA" || !u {
		t.Errorf("Mode = %q unanimous=%v", v, u)
	}
	v, u = Mode(nil)
	if v != "" || !u {
		t.Errorf("Mode(nil) = %q unanimous=%v", v, u)
	}
}
