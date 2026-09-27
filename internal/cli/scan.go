package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"cfscan/internal/config"
	"cfscan/internal/engine"
	"cfscan/internal/probe"
	"cfscan/internal/progress"
	"cfscan/internal/ranges"
	"cfscan/internal/report"
	"cfscan/internal/sysx"
)

// maxTestTargets bounds `cfscan test`; larger sets belong to `scan --ranges`.
const maxTestTargets = 1 << 16

// probeHook lets tests route probes into a fake network.
var probeHook func(*probe.Config)

func runScan(cmd string, args []string, e env) int {
	var o options
	fs := newFlagSet(cmd, &o, e.stderr)
	usage := scanUsage
	if cmd == "test" {
		usage = testUsage
	}
	pos, code, ok := parse(fs, args, usage, e)
	if !ok {
		return code
	}
	if cmd == "scan" && len(pos) > 0 {
		errorf(e, "scan takes no arguments (got %q); use --ranges to choose what to scan", pos[0])
		return exitUsage
	}
	cfg, err := buildConfig(cmd, fs, &o)
	if err != nil {
		errorf(e, "%v", err)
		return exitUsage
	}
	format, _ := report.ParseFormat(o.format)

	printer := progress.New(e.stderr, e.isTTY, o.quiet, string(cfg.Mode))

	// Address space: what to scan, or (test mode) where canaries come from.
	space, err := resolveSpace(cmd, &o, &cfg, printer)
	if err != nil {
		errorf(e, "%v", err)
		return exitUsage
	}
	var targets []netip.Addr
	if cmd == "test" {
		if targets, err = testTargets(pos, o.input, e.stdin); err != nil {
			errorf(e, "%v", err)
			return exitUsage
		}
	}

	if limit := sysx.FileLimit(); limit > 0 && uint64(cfg.Concurrency)+128 > limit {
		n := max(int(limit)-128, 1)
		printer.Logf("open-file limit is %d; capping concurrency at %d (raise it with 'ulimit -n')", limit, n)
		cfg.Concurrency = n
		cfg.MinConcurrency = min(cfg.MinConcurrency, n)
	}

	pc := probe.Config{SNI: cfg.SNI, Port: cfg.Port}
	if probeHook != nil {
		probeHook(&pc)
	}
	prober, err := probe.New(pc)
	if err != nil {
		errorf(e, "%v", err)
		return exitUsage
	}
	eng, err := engine.New(cfg, space, prober, printer)
	if err != nil {
		errorf(e, "%v", err)
		return exitUsage
	}

	announce(printer, cmd, &cfg, space, len(targets))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	interrupted := make(chan struct{})
	stopSignals := onInterrupt(func() {
		close(interrupted)
		printer.Logf("interrupted: finishing with what has been measured (press Ctrl+C again to quit now)")
		cancel()
	}, func() {
		printer.Stop()
		fmt.Fprintln(e.stderr, "cfscan: aborted")
		os.Exit(exitInterrupted)
	})
	defer stopSignals()

	printer.Start()
	var res *engine.Result
	if cmd == "test" {
		res, err = eng.Test(ctx, targets)
	} else {
		res, err = eng.Scan(ctx)
	}
	printer.Stop()

	if res == nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(e.stderr, "cfscan: interrupted before any result")
			return exitInterrupted
		}
		errorf(e, "%v", err)
		return exitError
	}
	if werr := report.Write(e.stdout, format, res, o.verbose); werr != nil {
		errorf(e, "writing results: %v", werr)
		return exitError
	}
	if o.out != "" {
		paths, werr := report.WriteDir(o.out, res)
		if werr != nil {
			errorf(e, "saving results: %v", werr)
			return exitError
		}
		if !o.quiet {
			fmt.Fprintf(e.stderr, "saved %v\n", paths)
		}
	}
	switch {
	case err != nil:
		errorf(e, "%v", err)
		return exitError
	case isClosed(interrupted):
		return exitInterrupted
	}
	return exitOK
}

// resolveSpace decides which addresses to scan (scan) or to draw canaries
// from (test).
func resolveSpace(cmd string, o *options, cfg *config.Config, printer *progress.Printer) (*ranges.Space, error) {
	include := ranges.Cloudflare()
	if cmd == "scan" {
		var custom []netip.Prefix
		if o.ranges != "" {
			ps, err := ranges.ParseList(o.ranges)
			if err != nil {
				return nil, fmt.Errorf("--ranges: %v", err)
			}
			custom = append(custom, ps...)
		}
		if o.rangesFile != "" {
			ps, err := readPrefixFile(o.rangesFile, nil)
			if err != nil {
				return nil, fmt.Errorf("--ranges-file: %v", err)
			}
			custom = append(custom, ps...)
		}
		switch {
		case len(custom) > 0:
			include = custom
		case o.fetchRanges:
			ps, err := fetchRanges()
			if err != nil {
				printer.Logf("warning: could not fetch the current Cloudflare list (%v); using the built-in copy", err)
			} else {
				include = ps
			}
		}
	}
	cfg.Include = include
	space, err := ranges.NewSpace(include, cfg.Exclude)
	if errors.Is(err, ranges.ErrEmpty) {
		return nil, errors.New("nothing to scan: the exclusions cover every range")
	}
	return space, err
}

func fetchRanges() ([]netip.Prefix, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return ranges.Fetch(ctx, &http.Client{})
}

func readPrefixFile(path string, stdin io.Reader) ([]netip.Prefix, error) {
	if path == "-" {
		if stdin == nil {
			return nil, errors.New("stdin is not available")
		}
		return ranges.Parse(stdin)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ranges.Parse(f)
}

// testTargets collects addresses from arguments and an optional file.
// Single addresses are kept as given; CIDRs expand to their usable hosts.
func testTargets(args []string, input string, stdin io.Reader) ([]netip.Addr, error) {
	var prefixes []netip.Prefix
	for _, a := range args {
		ps, err := ranges.ParseList(a)
		if err != nil {
			return nil, err
		}
		prefixes = append(prefixes, ps...)
	}
	if input != "" {
		ps, err := readPrefixFile(input, stdin)
		if err != nil {
			return nil, fmt.Errorf("--input: %v", err)
		}
		prefixes = append(prefixes, ps...)
	}
	if len(prefixes) == 0 {
		return nil, errors.New("no addresses to test: pass IPs or CIDRs as arguments, or use -i FILE")
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	add := func(a netip.Addr) {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	var wide []netip.Prefix
	for _, p := range prefixes {
		if p.IsSingleIP() {
			add(p.Addr())
		} else {
			wide = append(wide, p)
		}
	}
	if len(wide) > 0 {
		sp, err := ranges.NewSpace(wide, nil)
		if err != nil {
			return nil, err
		}
		if sp.NumHosts()+len(out) > maxTestTargets {
			return nil, fmt.Errorf("%d addresses is too many to test; use 'cfscan scan --ranges' instead", sp.NumHosts()+len(out))
		}
		for _, a := range sp.Hosts() {
			add(a)
		}
	}
	return out, nil
}

func announce(p *progress.Printer, cmd string, cfg *config.Config, space *ranges.Space, targets int) {
	what := fmt.Sprintf("%d /24 blocks (%d addresses)", space.NumBlocks(), space.NumHosts())
	if cmd == "test" {
		what = fmt.Sprintf("%d addresses", targets)
	} else if cfg.Mode == config.Quick && cfg.SampleBlocks < space.NumBlocks() {
		what += fmt.Sprintf(", sampling %d", cfg.SampleBlocks)
	}
	p.Logf("cfscan %s · %s · SNI %s · up to %d probes at once", cfg.Mode, what, cfg.SNI, cfg.Concurrency)
	if cfg.SNI == config.DefaultSNI {
		p.Logf("tip: pass --sni with a domain you serve through Cloudflare to measure filtering of your own domain")
	}
}

// onInterrupt calls first on the first SIGINT/SIGTERM and again on the
// second. The returned function stops listening.
func onInterrupt(first, again func()) func() {
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		select {
		case <-ch:
			first()
		case <-done:
			return
		}
		select {
		case <-ch:
			again()
		case <-done:
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}

func isClosed(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
