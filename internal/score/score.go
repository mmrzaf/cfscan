// Package score turns measurements of an edge address into a single 0–100
// score and picks a diverse set of winners.
//
// Each measured quantity maps onto a 0–1 scale with a smooth saturating curve
// (x/(x+ref) or ref/(ref+x)), so there are no cliffs and no dependence on
// what else was measured in the same run. Quantities that were not measured
// are left out and the remaining weights are renormalized. Packet loss is not
// a weighted term but a multiplier: an address that drops connections is not
// good however fast it is.
package score

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// Weights sets the relative importance of each component.
type Weights struct {
	Latency float64 `json:"latency"`
	Jitter  float64 `json:"jitter"`
	Down    float64 `json:"down"`
	Up      float64 `json:"up"`
	Colo    float64 `json:"colo"`
	Origin  float64 `json:"origin"`
}

// DefaultWeights favours latency and stability, which matter most for an
// interactive tunnel, then throughput.
func DefaultWeights() Weights {
	return Weights{Latency: 0.35, Jitter: 0.15, Down: 0.15, Up: 0.10, Colo: 0.10, Origin: 0.15}
}

// String formats weights in the syntax ParseWeights accepts.
func (w Weights) String() string {
	return fmt.Sprintf("latency=%g,jitter=%g,down=%g,up=%g,colo=%g,origin=%g",
		w.Latency, w.Jitter, w.Down, w.Up, w.Colo, w.Origin)
}

// Validate checks that weights are non-negative and not all zero.
func (w Weights) Validate() error {
	vals := []float64{w.Latency, w.Jitter, w.Down, w.Up, w.Colo, w.Origin}
	sum := 0.0
	for _, v := range vals {
		if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("weights must be finite and non-negative (%s)", w)
		}
		sum += v
	}
	if sum == 0 {
		return fmt.Errorf("at least one weight must be positive")
	}
	return nil
}

// ParseWeights parses "name=value" pairs separated by commas and applies them
// on top of base. Names: latency, jitter, down, up, colo, origin.
func ParseWeights(s string, base Weights) (Weights, error) {
	w := base
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return w, fmt.Errorf("weight %q: want name=value", part)
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			return w, fmt.Errorf("weight %q: %v", part, err)
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "latency", "rtt":
			w.Latency = f
		case "jitter":
			w.Jitter = f
		case "down", "download":
			w.Down = f
		case "up", "upload":
			w.Up = f
		case "colo":
			w.Colo = f
		case "origin":
			w.Origin = f
		default:
			return w, fmt.Errorf("unknown weight %q (want latency, jitter, down, up, colo or origin)", k)
		}
	}
	return w, w.Validate()
}

// ColoMatch says how well the serving data center suits the user.
type ColoMatch uint8

// Colo match levels.
const (
	ColoUnknown ColoMatch = iota
	ColoOther
	ColoPreferred
)

// MatchColo classifies colo against the preferred list (case-insensitive).
func MatchColo(colo string, preferred []string) ColoMatch {
	if colo == "" {
		return ColoUnknown
	}
	for _, p := range preferred {
		if strings.EqualFold(p, colo) {
			return ColoPreferred
		}
	}
	return ColoOther
}

// Factor returns the colo component value.
func (m ColoMatch) Factor() float64 {
	switch m {
	case ColoPreferred:
		return 1
	case ColoOther:
		return 0.5
	}
	return 0.3
}

// Input holds everything known about one address.
type Input struct {
	RTT    time.Duration // median TCP connect time
	P90    time.Duration // 90th percentile TCP connect time
	Jitter time.Duration
	Loss   float64 // fraction of failed rounds, 0–1
	Down   float64 // Mbit/s; negative when not measured
	Up     float64 // Mbit/s; negative when not measured
	Colo   ColoMatch
	Origin time.Duration // median end-to-end TTFB; 0 when not measured
}

// Reference points: the value at which a component scores 0.5.
const (
	refLatency = 100 * time.Millisecond
	refJitter  = 20 * time.Millisecond
	refDown    = 10.0 // Mbit/s
	refUp      = 5.0  // Mbit/s
	refOrigin  = 250 * time.Millisecond
)

// Score returns a 0–100 score; higher is better.
func Score(in Input, w Weights) float64 {
	type term struct{ v, w float64 }
	eff := time.Duration(0.7*float64(in.RTT) + 0.3*float64(max(in.P90, in.RTT)))
	terms := []term{
		{inverse(eff, refLatency), w.Latency},
		{inverse(in.Jitter, refJitter), w.Jitter},
		{in.Colo.Factor(), w.Colo},
	}
	if in.Down >= 0 {
		terms = append(terms, term{saturate(in.Down, refDown), w.Down})
	}
	if in.Up >= 0 {
		terms = append(terms, term{saturate(in.Up, refUp), w.Up})
	}
	if in.Origin > 0 {
		terms = append(terms, term{inverse(in.Origin, refOrigin), w.Origin})
	}
	var sum, wsum float64
	for _, t := range terms {
		sum += t.v * t.w
		wsum += t.w
	}
	if wsum == 0 {
		return 0
	}
	loss := min(max(in.Loss, 0), 1)
	reliability := (1 - loss) * (1 - loss)
	return 100 * sum / wsum * reliability
}

// inverse maps a duration to (0, 1]: 1 at zero, 0.5 at ref.
func inverse(d, ref time.Duration) float64 {
	if d < 0 {
		d = 0
	}
	return float64(ref) / float64(ref+d)
}

// saturate maps a rate to [0, 1): 0 at zero, 0.5 at ref.
func saturate(x, ref float64) float64 {
	if x <= 0 {
		return 0
	}
	return x / (x + ref)
}
