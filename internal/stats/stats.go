// Package stats provides the small set of robust latency statistics cfscan
// ranks by. Medians and high percentiles are preferred over means and minima:
// a single lucky sample should never make an address look good.
package stats

import (
	"slices"
	"time"
)

// Median returns the median of xs, or 0 when xs is empty.
func Median(xs []time.Duration) time.Duration { return Percentile(xs, 0.5) }

// Percentile returns the p-quantile (0 <= p <= 1) of xs using linear
// interpolation between closest ranks, or 0 when xs is empty.
func Percentile(xs []time.Duration, p float64) time.Duration {
	if len(xs) == 0 {
		return 0
	}
	s := slices.Clone(xs)
	slices.Sort(s)
	p = min(max(p, 0), 1)
	pos := p * float64(len(s)-1)
	lo := int(pos)
	if lo >= len(s)-1 {
		return s[len(s)-1]
	}
	frac := pos - float64(lo)
	return s[lo] + time.Duration(frac*float64(s[lo+1]-s[lo]))
}

// Jitter returns the mean absolute difference between consecutive samples,
// the same idea as RFC 3550 interarrival jitter. It reflects how much latency
// moves from one connection to the next, which is what a proxy user feels.
func Jitter(xs []time.Duration) time.Duration {
	if len(xs) < 2 {
		return 0
	}
	var sum time.Duration
	for i := 1; i < len(xs); i++ {
		d := xs[i] - xs[i-1]
		if d < 0 {
			d = -d
		}
		sum += d
	}
	return sum / time.Duration(len(xs)-1)
}

// Min returns the smallest sample, or 0 when xs is empty.
func Min(xs []time.Duration) time.Duration {
	if len(xs) == 0 {
		return 0
	}
	return slices.Min(xs)
}

// Mode returns the most frequent non-empty string and whether every non-empty
// value was the same. Ties resolve to the value seen first.
func Mode(xs []string) (value string, unanimous bool) {
	counts := map[string]int{}
	best := 0
	for _, x := range xs {
		if x == "" {
			continue
		}
		counts[x]++
		if counts[x] > best {
			best, value = counts[x], x
		}
	}
	return value, len(counts) <= 1
}
