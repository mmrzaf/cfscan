// Package cli implements the cfscan command line.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
)

// version is set at build time with -ldflags "-X cfscan/internal/cli.version=v1.2.3".
var version = ""

// Exit codes.
const (
	exitOK          = 0
	exitError       = 1
	exitUsage       = 2
	exitInterrupted = 130
)

// env is what a command runs against; tests replace parts of it.
type env struct {
	stdout, stderr io.Writer
	stdin          io.Reader
	isTTY          bool
}

// Main runs cfscan with args (without the program name) and returns the
// process exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	return run(args, env{stdout: stdout, stderr: stderr, stdin: os.Stdin, isTTY: isTerminal(os.Stderr)})
}

func run(args []string, e env) int {
	if len(args) == 0 {
		fmt.Fprint(e.stderr, mainUsage)
		return exitUsage
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "scan", "test":
		return runScan(cmd, rest, e)
	case "ranges":
		return runRanges(rest, e)
	case "version", "--version", "-version":
		fmt.Fprintln(e.stdout, versionString())
		return exitOK
	case "help", "-h", "--help", "-help":
		if len(rest) > 0 {
			return run([]string{rest[0], "-h"}, e)
		}
		fmt.Fprint(e.stdout, mainUsage)
		return exitOK
	}
	fmt.Fprintf(e.stderr, "cfscan: unknown command %q\n\n%s", cmd, mainUsage)
	return exitUsage
}

// parse parses a command's flags, printing help or usage errors.
func parse(fs *flag.FlagSet, args []string, usage string, e env) ([]string, int, bool) {
	fs.Usage = func() {}
	pos, err := parseArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(e.stdout, usage)
		return nil, exitOK, false
	}
	if err != nil {
		fmt.Fprintf(e.stderr, "Run '%s -h' for help.\n", fs.Name())
		return nil, exitUsage, false
	}
	return pos, 0, true
}

func versionString() string {
	v := version
	if v == "" {
		v = "dev"
		if bi, ok := debug.ReadBuildInfo(); ok {
			mv := bi.Main.Version
			if strings.HasPrefix(mv, "v") && !strings.ContainsAny(mv, "-+") {
				v = mv // a clean release tag, e.g. from go install
			} else {
				rev, dirty := "", false
				for _, s := range bi.Settings {
					switch s.Key {
					case "vcs.revision":
						rev = s.Value[:min(7, len(s.Value))]
					case "vcs.modified":
						dirty = s.Value == "true"
					}
				}
				if rev != "" {
					v += "+" + rev
					if dirty {
						v += "-dirty"
					}
				}
			}
		}
	}
	return fmt.Sprintf("cfscan %s (%s %s/%s)", v, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0 && os.Getenv("TERM") != "dumb"
}

func errorf(e env, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintf(e.stderr, "cfscan: %s\n", strings.TrimSpace(msg))
}

const mainUsage = `cfscan finds the fastest, cleanest Cloudflare IPv4 edge addresses from the
network you are on, for use with Xray (XHTTP), V2Ray and similar tools.

Usage:
  cfscan scan   [flags]               discover and rank addresses
  cfscan test   [flags] [IP|CIDR...]  evaluate specific addresses
  cfscan ranges [flags]               show the Cloudflare ranges in use
  cfscan version

Run 'cfscan <command> -h' for a command's flags.

Examples:
  cfscan scan --sni your.domain.com                 smart scan (about 5-10 minutes)
  cfscan scan -m quick --sni your.domain.com        quick scan (about a minute)
  cfscan scan -m full --sni your.domain.com -o out  every address, results saved to ./out
  cfscan test --sni your.domain.com -i out/best.txt re-check yesterday's winners
`
