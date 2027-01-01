package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"cfscan/internal/config"
	"cfscan/internal/ranges"
	"cfscan/internal/report"
	"cfscan/internal/score"
)

// options holds raw flag values for the scan and test commands. Settings
// whose defaults depend on the mode are only applied when the flag was set.
type options struct {
	mode string

	sni       string
	port      int
	origin    string
	speedHost string

	ranges      string
	rangesFile  string
	exclude     string
	fetchRanges bool

	concurrency int
	timeout     time.Duration
	seed        uint64

	finalists  int
	rounds     int
	interval   time.Duration
	hold       time.Duration
	allowHTTP1 bool
	requireH2  bool
	maxLoss    float64
	noSpeed    bool
	down       string
	up         string
	speedCount int

	top     int
	per24   int
	per16   int
	prefer  string
	weights string

	format  string
	out     string
	verbose bool
	quiet   bool

	input string // test only
}

// aliases maps short flag names to their long form.
var aliases = map[string]string{
	"m": "mode",
	"c": "concurrency",
	"n": "top",
	"f": "format",
	"o": "out",
	"v": "verbose",
	"q": "quiet",
	"i": "input",
}

func newFlagSet(cmd string, o *options, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("cfscan "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)

	str := func(p *string, name, short, def string) {
		fs.StringVar(p, name, def, "")
		if short != "" {
			fs.StringVar(p, short, def, "")
		}
	}
	boolean := func(p *bool, name, short string) {
		fs.BoolVar(p, name, false, "")
		if short != "" {
			fs.BoolVar(p, short, false, "")
		}
	}
	integer := func(p *int, name, short string) {
		fs.IntVar(p, name, 0, "")
		if short != "" {
			fs.IntVar(p, short, 0, "")
		}
	}

	if cmd == "scan" {
		str(&o.mode, "mode", "m", string(config.Smart))
		str(&o.ranges, "ranges", "", "")
		str(&o.rangesFile, "ranges-file", "", "")
		str(&o.exclude, "exclude", "", "")
		boolean(&o.fetchRanges, "fetch-ranges", "")
	} else {
		str(&o.input, "input", "i", "")
	}

	str(&o.sni, "sni", "", config.DefaultSNI)
	fs.IntVar(&o.port, "port", 443, "")
	str(&o.origin, "origin", "", "")
	str(&o.speedHost, "speed-host", "", config.DefaultSpeedHost)

	integer(&o.concurrency, "concurrency", "c")
	fs.DurationVar(&o.timeout, "timeout", 0, "")
	fs.Uint64Var(&o.seed, "seed", 0, "")

	integer(&o.finalists, "finalists", "")
	integer(&o.rounds, "rounds", "")
	fs.DurationVar(&o.interval, "interval", 0, "")
	fs.DurationVar(&o.hold, "hold", 0, "")
	boolean(&o.allowHTTP1, "allow-http1", "")
	boolean(&o.requireH2, "require-h2", "")
	fs.Float64Var(&o.maxLoss, "max-loss", 0, "")
	boolean(&o.noSpeed, "no-speed", "")
	str(&o.down, "down", "", "")
	str(&o.up, "up", "", "")
	integer(&o.speedCount, "speed-count", "")

	integer(&o.top, "top", "n")
	integer(&o.per24, "per-24", "")
	integer(&o.per16, "per-16", "")
	str(&o.prefer, "prefer-colo", "", "")
	str(&o.weights, "weights", "", "")

	str(&o.format, "format", "f", string(report.Table))
	str(&o.out, "out", "o", "")
	boolean(&o.verbose, "verbose", "v")
	boolean(&o.quiet, "quiet", "q")
	return fs
}

// parseArgs parses flags that may be interleaved with positional arguments.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		// flag stops at the first non-flag; a preceding "--" ends flags.
		if consumedTerminator(args, rest) {
			return append(pos, rest...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func consumedTerminator(args, rest []string) bool {
	i := len(args) - len(rest)
	return i > 0 && args[i-1] == "--"
}

// buildConfig turns parsed options into a validated scan configuration.
func buildConfig(cmd string, fs *flag.FlagSet, o *options) (config.Config, error) {
	mode := config.Test
	if cmd == "scan" {
		m, err := config.ParseMode(o.mode)
		if err != nil {
			return config.Config{}, err
		}
		mode = m
	}
	c := config.Default(mode)
	c.SNI = strings.TrimSpace(o.sni)
	c.Port = o.port
	c.SpeedHost = strings.TrimSpace(o.speedHost)

	var errs []error
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		name := f.Name
		if long, ok := aliases[name]; ok {
			name = long
		}
		set[name] = true
	})

	if o.origin != "" {
		u, err := url.Parse(strings.TrimSpace(o.origin))
		if err != nil {
			errs = append(errs, fmt.Errorf("--origin: %w", err))
		} else {
			c.Origin = u
		}
	}
	if set["concurrency"] {
		c.Concurrency = o.concurrency
		c.MinConcurrency = min(c.MinConcurrency, max(o.concurrency, 1))
	}
	if set["timeout"] {
		c.Timeout = o.timeout
	}
	if set["seed"] {
		c.Seed = o.seed
	}
	if set["finalists"] {
		c.Finalists = o.finalists
	}
	if set["rounds"] {
		c.Rounds = o.rounds
	}
	if set["interval"] {
		c.RoundInterval = o.interval
	}
	if set["hold"] {
		c.Hold = o.hold
	}
	// HTTP/1.1 is accepted by default; --allow-http1 is kept so existing
	// command lines keep working.
	c.RequireH2 = o.requireH2
	if o.requireH2 && o.allowHTTP1 {
		errs = append(errs, errors.New("--require-h2 and --allow-http1 cannot be combined"))
	}
	if set["max-loss"] {
		c.MaxLoss = o.maxLoss
	}
	if o.noSpeed {
		c.Speed = false
	}
	if set["down"] {
		n, err := parseSize(o.down)
		if err != nil {
			errs = append(errs, fmt.Errorf("--down: %w", err))
		}
		c.DownBytes = n
	}
	if set["up"] {
		n, err := parseSize(o.up)
		if err != nil {
			errs = append(errs, fmt.Errorf("--up: %w", err))
		}
		c.UpBytes = n
	}
	if set["speed-count"] {
		c.SpeedCount = o.speedCount
	}
	if set["top"] {
		c.Top = o.top
	}
	if set["per-24"] {
		c.MaxPer24 = o.per24
	}
	if set["per-16"] {
		c.MaxPer16 = o.per16
	}
	if set["prefer-colo"] {
		c.PreferColos = parseColos(o.prefer)
	}
	if set["weights"] {
		w, err := score.ParseWeights(o.weights, c.Weights)
		if err != nil {
			errs = append(errs, fmt.Errorf("--weights: %w", err))
		}
		c.Weights = w
	}
	if cmd == "scan" {
		if o.exclude != "" {
			ps, err := ranges.ParseList(o.exclude)
			if err != nil {
				errs = append(errs, fmt.Errorf("--exclude: %w", err))
			}
			c.Exclude = ps
		}
	}
	if _, err := report.ParseFormat(o.format); err != nil {
		errs = append(errs, fmt.Errorf("--format: %w", err))
	}
	if o.quiet && o.verbose {
		errs = append(errs, errors.New("--quiet and --verbose cannot be combined"))
	}
	if err := errors.Join(errs...); err != nil {
		return c, err
	}
	return c, c.Validate()
}

func parseColos(s string) []string {
	if strings.EqualFold(strings.TrimSpace(s), "none") {
		return nil
	}
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		out = append(out, strings.ToUpper(f))
	}
	return out
}

// parseSize parses a byte size such as "512KB", "1MB", "1.5M" or "65536".
// K, M and G are binary multiples.
func parseSize(s string) (int64, error) {
	t := strings.ToUpper(strings.TrimSpace(s))
	mult := int64(1)
	for _, u := range []struct {
		suffix string
		mult   int64
	}{
		{"GIB", 1 << 30},
		{"MIB", 1 << 20},
		{"KIB", 1 << 10},
		{"GB", 1 << 30},
		{"MB", 1 << 20},
		{"KB", 1 << 10},
		{"G", 1 << 30},
		{"M", 1 << 20},
		{"K", 1 << 10},
		{"B", 1},
	} {
		if strings.HasSuffix(t, u.suffix) {
			t, mult = strings.TrimSpace(strings.TrimSuffix(t, u.suffix)), u.mult
			break
		}
	}
	v, err := strconv.ParseFloat(t, 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid size %q (examples: 512KB, 1MB, 0)", s)
	}
	return int64(v * float64(mult)), nil
}
