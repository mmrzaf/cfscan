// Package config defines every tunable of a scan and the presets behind the
// quick, smart, full and test modes.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"cfscan/internal/score"
)

// Mode selects a scanning strategy.
type Mode string

// Modes.
const (
	// Quick samples part of the space and runs short finals (about a minute).
	Quick Mode = "quick"
	// Smart sweeps every /24, drills into the best ones and runs full finals.
	Smart Mode = "smart"
	// Full probes every address before the finals.
	Full Mode = "full"
	// Test skips discovery and evaluates addresses the user supplies.
	Test Mode = "test"
)

// ParseMode parses a scan mode name.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(strings.ToLower(strings.TrimSpace(s))); m {
	case Quick, Smart, Full:
		return m, nil
	}
	return "", fmt.Errorf("unknown mode %q (want quick, smart or full)", s)
}

// Default SNI and speed-test host.
const (
	DefaultSNI       = "speed.cloudflare.com"
	DefaultSpeedHost = "speed.cloudflare.com"
)

// DefaultPreferColos lists Cloudflare data centers close to an origin in
// Germany: German colos first, then their near neighbours.
var DefaultPreferColos = []string{
	"FRA", "DUS", "HAM", "MUC", "BER", "STR",
	"AMS", "BRU", "LUX", "CDG", "ZRH", "VIE", "PRG", "CPH", "WAW", "MXP", "MRS", "LHR", "ARN",
}

// Config holds every setting of a scan.
type Config struct {
	Mode Mode

	// Target.
	SNI       string   // TLS server name and Host for edge checks
	Port      int      // TCP port
	SpeedHost string   // host serving /__down and /__up
	Origin    *url.URL // optional end-to-end check URL (https)

	// Address space (nil Include = Cloudflare's list).
	Include []netip.Prefix
	Exclude []netip.Prefix

	// Concurrency and timeouts.
	Concurrency    int           // upper bound of in-flight probes
	MinConcurrency int           // floor when backing off
	Timeout        time.Duration // upper bound of one handshake probe
	MinTimeout     time.Duration // floor of the adaptive timeout

	// Network health monitoring.
	Canaries       int
	CanaryInterval time.Duration

	// Discovery (quick and smart).
	SampleBlocks  int  // /24s sampled in the sweep (0 = all)
	ExpandBlocks  int  // extra /24s sampled in the most promising /16s
	Rescue        bool // re-probe failed /24s in areas that mostly work
	ConfirmBlocks int  // /24s confirmed with full checks
	ConfirmIPs    int  // extra addresses checked per confirmed /24
	DeepBlocks    int  // /24s scanned in depth
	DeepHosts     int  // addresses per deep /24 (0 = all)
	DeepVerify    int  // fastest addresses per deep /24 verified with a trace
	BlocksPer16   int  // cap on deep /24s from one /16 (0 = none)

	// Full mode.
	VerifyIPs int // fastest addresses verified with a trace after the sweep

	// Finals.
	Finalists      int
	Rounds         int
	RoundInterval  time.Duration
	Hold           time.Duration // 0 disables the hold test
	RequireH2      bool          // reject addresses that do not negotiate HTTP/2
	MaxLoss        float64
	Speed          bool
	SpeedCount     int // finalists speed-tested (0 = automatic)
	DownBytes      int64
	UpBytes        int64
	SpeedTimeout   time.Duration
	OriginRequests int

	// Ranking and output.
	Top         int
	MaxPer24    int
	MaxPer16    int
	PreferColos []string
	Weights     score.Weights
	Seed        uint64 // 0 = random
}

// Default returns the preset for mode.
func Default(mode Mode) Config {
	c := Config{
		Mode:           mode,
		SNI:            DefaultSNI,
		Port:           443,
		SpeedHost:      DefaultSpeedHost,
		MinConcurrency: 8,
		Timeout:        4 * time.Second,
		MinTimeout:     time.Second,
		Canaries:       3,
		CanaryInterval: 2 * time.Second,
		MaxLoss:        0.2,
		Speed:          true,
		OriginRequests: 3,
		Top:            10,
		MaxPer24:       2,
		MaxPer16:       4,
		PreferColos:    append([]string(nil), DefaultPreferColos...),
		Weights:        score.DefaultWeights(),
	}
	switch mode {
	case Quick:
		c.Concurrency = 128
		c.SampleBlocks = 1200
		c.ExpandBlocks = 400
		c.Rescue = true
		c.ConfirmBlocks = 120
		c.ConfirmIPs = 2
		c.DeepBlocks = 12
		c.DeepHosts = 32
		c.DeepVerify = 3
		c.BlocksPer16 = 3
		c.Finalists = 16
		c.Rounds = 5
		c.RoundInterval = time.Second
		c.Hold = 8 * time.Second
		c.DownBytes = 512 << 10
		c.UpBytes = 256 << 10
		c.SpeedTimeout = 5 * time.Second
	case Full:
		c.Concurrency = 384
		c.VerifyIPs = 1500
		c.Finalists = 40
		c.Rounds = 15
		c.RoundInterval = 3 * time.Second
		c.Hold = 30 * time.Second
		c.DownBytes = 2 << 20
		c.UpBytes = 1 << 20
		c.SpeedTimeout = 10 * time.Second
	case Test:
		c.Concurrency = 64
		c.Finalists = 64
		c.Rounds = 10
		c.RoundInterval = 2 * time.Second
		c.Hold = 20 * time.Second
		c.DownBytes = 1 << 20
		c.UpBytes = 512 << 10
		c.SpeedTimeout = 8 * time.Second
		c.MaxPer24 = 0
		c.MaxPer16 = 0
	default: // Smart
		c.Mode = Smart
		c.Concurrency = 192
		c.Rescue = true
		c.ConfirmBlocks = 500
		c.ConfirmIPs = 4
		c.DeepBlocks = 40
		c.DeepVerify = 6
		c.BlocksPer16 = 3
		c.Finalists = 30
		c.Rounds = 10
		c.RoundInterval = 3 * time.Second
		c.Hold = 20 * time.Second
		c.DownBytes = 1 << 20
		c.UpBytes = 512 << 10
		c.SpeedTimeout = 8 * time.Second
	}
	return c
}

// SpeedSet returns how many finalists get a bandwidth test.
func (c *Config) SpeedSet() int {
	if c.SpeedCount > 0 {
		return c.SpeedCount
	}
	return c.Top + (c.Top+1)/2
}

// Validate reports the first invalid setting.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if err := ValidateHost(c.SNI); err != nil {
		add("--sni: %v", err)
	}
	if c.Speed {
		if err := ValidateHost(c.SpeedHost); err != nil {
			add("--speed-host: %v", err)
		}
	}
	if c.Port < 1 || c.Port > 65535 {
		add("--port: %d is not a valid port", c.Port)
	}
	if c.Origin != nil {
		if c.Origin.Scheme != "https" || c.Origin.Hostname() == "" {
			add("--origin: %q must be an https:// URL with a host", c.Origin)
		}
	}
	if c.Concurrency < 1 {
		add("--concurrency: must be at least 1")
	}
	if c.MinConcurrency < 1 || c.MinConcurrency > c.Concurrency {
		c.MinConcurrency = min(max(c.MinConcurrency, 1), max(c.Concurrency, 1))
	}
	if c.Timeout < 100*time.Millisecond {
		add("--timeout: %v is too short (minimum 100ms)", c.Timeout)
	}
	if c.MinTimeout <= 0 || c.MinTimeout > c.Timeout {
		c.MinTimeout = min(time.Second, c.Timeout)
	}
	if c.Rounds < 1 {
		add("--rounds: must be at least 1")
	}
	if c.RoundInterval < 0 || c.Hold < 0 || c.SpeedTimeout < 0 {
		add("durations must not be negative")
	}
	if c.MaxLoss < 0 || c.MaxLoss > 1 {
		add("--max-loss: %v is not between 0 and 1", c.MaxLoss)
	}
	if c.Top < 1 {
		add("--top: must be at least 1")
	}
	if c.Finalists < 1 {
		add("--finalists: must be at least 1")
	}
	if c.Speed && (c.DownBytes < 0 || c.UpBytes < 0 || (c.DownBytes == 0 && c.UpBytes == 0)) {
		add("--down/--up: sizes must be non-negative and not both zero (use --no-speed to skip)")
	}
	if c.Speed && c.SpeedTimeout == 0 {
		add("--speed-timeout: must be positive")
	}
	if c.MaxPer24 < 0 || c.MaxPer16 < 0 {
		add("--per-24/--per-16: must not be negative")
	}
	if c.OriginRequests < 1 {
		c.OriginRequests = 1
	}
	if err := c.Weights.Validate(); err != nil {
		add("--weights: %v", err)
	}
	return errors.Join(errs...)
}

// ValidateHost checks that s looks like a DNS host name.
func ValidateHost(s string) error {
	if s == "" {
		return errors.New("host name is empty")
	}
	if strings.Contains(s, "://") || strings.ContainsAny(s, "/ :") {
		return fmt.Errorf("%q is not a bare host name (drop the scheme, port and path)", s)
	}
	if len(s) > 253 {
		return fmt.Errorf("%q is too long", s)
	}
	for _, label := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("%q is not a valid host name", s)
		}
		for _, r := range label {
			if !(r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
				return fmt.Errorf("%q is not a valid host name", s)
			}
		}
	}
	return nil
}
