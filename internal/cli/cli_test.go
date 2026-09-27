package cli

import (
	"bytes"
	"flag"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"cfscan/internal/config"
	"cfscan/internal/probe"
	"cfscan/internal/testutil/fakecf"
)

func runCLI(t *testing.T, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(args, env{stdout: &out, stderr: &errb, stdin: strings.NewReader(stdin)})
	return out.String(), errb.String(), code
}

func TestNoArgsPrintsUsage(t *testing.T) {
	_, errOut, code := runCLI(t, "")
	if code != exitUsage || !strings.Contains(errOut, "Usage:") {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
}

func TestHelp(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"--help"}, {"help", "scan"}, {"scan", "-h"}, {"test", "--help"}, {"ranges", "-h"}} {
		out, _, code := runCLI(t, "", args...)
		if code != exitOK || !strings.Contains(out, "Usage:") {
			t.Errorf("%v: code=%d out=%q", args, code, out)
		}
	}
}

func TestUnknownCommandAndFlag(t *testing.T) {
	if _, _, code := runCLI(t, "", "frobnicate"); code != exitUsage {
		t.Errorf("unknown command: code %d", code)
	}
	if _, errOut, code := runCLI(t, "", "scan", "--frobnicate"); code != exitUsage || !strings.Contains(errOut, "-h") {
		t.Errorf("unknown flag: code %d stderr %q", code, errOut)
	}
	if _, _, code := runCLI(t, "", "scan", "extra"); code != exitUsage {
		t.Errorf("positional argument to scan: code %d", code)
	}
}

func TestVersion(t *testing.T) {
	out, _, code := runCLI(t, "", "version")
	if code != exitOK || !strings.HasPrefix(out, "cfscan ") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestRanges(t *testing.T) {
	out, _, code := runCLI(t, "", "ranges")
	if code != exitOK || !strings.Contains(out, "5956") || !strings.Contains(out, "1512824") || !strings.Contains(out, "104.16.0.0/13") {
		t.Fatalf("code=%d out=%q", code, out)
	}
	out, _, _ = runCLI(t, "", "ranges", "--plain")
	if n := len(strings.Split(strings.TrimSpace(out), "\n")); n != 15 {
		t.Fatalf("plain output has %d lines, want 15", n)
	}
}

// Every flag must be documented, or users will never find it.
func TestUsageDocumentsEveryFlag(t *testing.T) {
	for cmd, usage := range map[string]string{"scan": scanUsage, "test": testUsage} {
		var o options
		fs := newFlagSet(cmd, &o, io.Discard)
		fs.VisitAll(func(f *flag.Flag) {
			if len(f.Name) == 1 {
				if !strings.Contains(usage, "-"+f.Name+",") {
					t.Errorf("%s usage lacks -%s", cmd, f.Name)
				}
				return
			}
			if !regexp.MustCompile(`--` + regexp.QuoteMeta(f.Name) + `\b`).MatchString(usage) {
				t.Errorf("%s usage lacks --%s", cmd, f.Name)
			}
		})
	}
}

func parseConfig(t *testing.T, cmd string, args ...string) (config.Config, []string, error) {
	t.Helper()
	var o options
	fs := newFlagSet(cmd, &o, io.Discard)
	pos, err := parseArgs(fs, args)
	if err != nil {
		t.Fatalf("parse %v: %v", args, err)
	}
	c, err := buildConfig(cmd, fs, &o)
	return c, pos, err
}

func TestBuildConfigOverrides(t *testing.T) {
	c, _, err := parseConfig(t, "scan", "-m", "quick", "--sni", "my.example.com", "-c", "50", "--rounds", "7",
		"--down", "2MB", "--up", "0", "--prefer-colo", "fra, ams", "--weights", "latency=1", "--per-24", "1",
		"--hold", "0", "--allow-http1", "--exclude", "104.16.0.0/16", "--origin", "https://my.example.com/x", "-n", "5")
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != config.Quick || c.SNI != "my.example.com" || c.Concurrency != 50 || c.Rounds != 7 ||
		c.DownBytes != 2<<20 || c.UpBytes != 0 || c.MaxPer24 != 1 || c.Hold != 0 || c.RequireH2 || c.Top != 5 {
		t.Errorf("overrides not applied: %+v", c)
	}
	if len(c.PreferColos) != 2 || c.PreferColos[0] != "FRA" || c.PreferColos[1] != "AMS" {
		t.Errorf("colos = %v", c.PreferColos)
	}
	if c.Weights.Latency != 1 || len(c.Exclude) != 1 || c.Origin.Host != "my.example.com" {
		t.Errorf("weights/exclude/origin: %+v %v %v", c.Weights, c.Exclude, c.Origin)
	}
	// Unset mode-dependent settings keep the preset.
	if q := config.Default(config.Quick); c.Finalists != q.Finalists || c.RoundInterval != q.RoundInterval {
		t.Errorf("preset values lost: finalists=%d interval=%v", c.Finalists, c.RoundInterval)
	}
}

func TestBuildConfigErrors(t *testing.T) {
	cases := [][]string{
		{"--down", "lots"},
		{"--origin", "http://plain.example.com"},
		{"--format", "xml"},
		{"-q", "-v"},
		{"--sni", "https://x.com"},
		{"-m", "turbo"},
		{"--weights", "speed=1"},
		{"--exclude", "not-a-cidr"},
	}
	for _, args := range cases {
		if _, _, err := parseConfig(t, "scan", args...); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestPreferColoNone(t *testing.T) {
	c, _, err := parseConfig(t, "scan", "--prefer-colo", "none")
	if err != nil || c.PreferColos != nil {
		t.Fatalf("colos=%v err=%v", c.PreferColos, err)
	}
}

func TestInterspersedArgs(t *testing.T) {
	c, pos, err := parseConfig(t, "test", "1.1.1.1", "--rounds", "3", "2.2.2.0/30", "-v", "--", "-3.3.3.3")
	if err != nil {
		t.Fatal(err)
	}
	if c.Rounds != 3 || strings.Join(pos, " ") != "1.1.1.1 2.2.2.0/30 -3.3.3.3" {
		t.Fatalf("rounds=%d pos=%v", c.Rounds, pos)
	}
}

func TestParseSize(t *testing.T) {
	cases := map[string]int64{"0": 0, "65536": 65536, "512KB": 512 << 10, "1MB": 1 << 20, "1.5M": 3 << 19, "2mib": 2 << 20, "1G": 1 << 30, "10B": 10}
	for in, want := range cases {
		got, err := parseSize(in)
		if err != nil || got != want {
			t.Errorf("parseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "MB", "-1KB", "one"} {
		if _, err := parseSize(bad); err == nil {
			t.Errorf("parseSize(%q) accepted", bad)
		}
	}
}

func TestTestTargets(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "best.txt")
	if err := os.WriteFile(file, []byte("# yesterday\n104.16.1.7\n172.64.0.0/30\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := testTargets([]string{"104.16.1.7", "104.16.2.0"}, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"104.16.1.7", "104.16.2.0", "172.64.0.1", "172.64.0.2", "172.64.0.3"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	fromStdin, err := testTargets(nil, "-", strings.NewReader("1.2.3.4\n"))
	if err != nil || len(fromStdin) != 1 {
		t.Fatalf("stdin: %v %v", fromStdin, err)
	}
	if _, err := testTargets(nil, "", nil); err == nil {
		t.Error("empty input accepted")
	}
	if _, err := testTargets([]string{"104.0.0.0/8"}, "", nil); err == nil {
		t.Error("a /8 should be too many to test")
	}
}

// fakeInternet routes every address to one fake edge.
func fakeInternet(t *testing.T) {
	t.Helper()
	ca := fakecf.NewCA(t)
	edge := fakecf.NewEdge(t, ca, "FRA")
	n := fakecf.NewNetwork(func(ip netip.Addr) fakecf.Behavior {
		if ip.As4()[3]%7 == 0 {
			return fakecf.Behavior{} // some addresses refuse
		}
		return fakecf.Behavior{Edge: edge, Latency: time.Duration(1+ip.As4()[3]%5) * time.Millisecond}
	})
	probeHook = func(c *probe.Config) {
		c.RootCAs = ca.Pool
		c.Dialer = n
	}
	t.Cleanup(func() { probeHook = nil })
}

var fast = []string{"--sni", fakecf.EdgeHost, "--speed-host", fakecf.SpeedHost, "--timeout", "500ms",
	"--rounds", "2", "--interval", "10ms", "--hold", "100ms", "--down", "32KB", "--up", "16KB", "-c", "16"}

func TestTestCommandEndToEnd(t *testing.T) {
	fakeInternet(t)
	args := append([]string{"test"}, fast...)
	args = append(args, "-f", "ips", "-i", "-", "10.9.0.1", "10.9.0.14")
	out, errOut, code := runCLI(t, "10.9.0.3\n", args...)
	if code != exitOK {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	got := strings.Fields(out)
	slices.Sort(got)
	if strings.Join(got, " ") != "10.9.0.1 10.9.0.3" {
		t.Fatalf("stdout = %q, want 10.9.0.1 and 10.9.0.3 (10.9.0.14 refuses)\n%s", out, errOut)
	}
}

func TestScanCommandEndToEnd(t *testing.T) {
	fakeInternet(t)
	dir := filepath.Join(t.TempDir(), "res")
	args := append([]string{"scan", "-m", "quick", "--ranges", "10.9.0.0/23", "-o", dir, "-n", "3", "-v"}, fast...)
	out, errOut, code := runCLI(t, "", args...)
	if code != exitOK {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"cfscan quick", "funnel", "best    10.9."} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, f := range []string{"best.txt", "results.csv", "results.json"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("%s not written: %v", f, err)
		}
	}
	best, _ := os.ReadFile(filepath.Join(dir, "best.txt"))
	ips := strings.Fields(string(best))
	// Two /24s with at most two picks each; an unlucky sample may lose one.
	if len(ips) < 1 || len(ips) > 3 {
		t.Errorf("best.txt has %d addresses, want 1-3\n%s\n%s", len(ips), out, errOut)
	}
	for _, s := range ips {
		a := netip.MustParseAddr(s)
		if !netip.MustParsePrefix("10.9.0.0/23").Contains(a) || a.As4()[3]%7 == 0 {
			t.Errorf("recommended unusable address %s", a)
		}
	}
}
