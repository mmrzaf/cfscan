package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cfscan/internal/config"
	"cfscan/internal/engine"
)

func sample() *engine.Result {
	a := engine.Finalist{IP: netip.MustParseAddr("104.16.1.7"), Colo: "FRA", ColoStable: true, RTT: 42 * time.Millisecond,
		P90: 48 * time.Millisecond, Jitter: 2 * time.Millisecond, TTFB: 50 * time.Millisecond, Rounds: 10,
		Proto: "HTTP/2.0", Hold: "ok", Down: 38.21, Up: 11, Origin: 120 * time.Millisecond, Score: 87.12}
	b := engine.Finalist{IP: netip.MustParseAddr("172.64.9.9"), Colo: "AMS", RTT: 55 * time.Millisecond,
		P90: 70 * time.Millisecond, Jitter: 9 * time.Millisecond, Rounds: 10, Loss: 0.1,
		Proto: "HTTP/2.0", Hold: "ok", Down: -1, Up: -1, Score: 70}
	c := engine.Finalist{IP: netip.MustParseAddr("104.16.1.99"), Colo: "FRA", RTT: 40 * time.Millisecond,
		Rounds: 10, Down: -1, Up: -1, Rejected: "connection hold failed: reset"}
	return &engine.Result{
		Mode: config.Smart, SNI: "example.com", Started: time.Unix(1_790_000_000, 0), Elapsed: 372 * time.Second,
		Seed: 99, Network: engine.Network{ClientIP: "5.160.1.2", Location: "IR", Colo: "FRA"},
		Canaries: []netip.Addr{netip.MustParseAddr("104.16.0.1")}, Hiccups: 1, Concurrency: 72, Timeout: 1200 * time.Millisecond,
		Stages: []engine.StageStat{
			{Name: "bootstrap", Probed: 192, OK: 150, Failures: map[string]int{"timeout": 42}},
			{Name: "sweep", Probed: 5956, OK: 2331, Failures: map[string]int{"timeout": 3000, "reset": 625}},
		},
		Ranges: []engine.RangeStat{{Prefix: netip.MustParsePrefix("104.16.0.0/13"), Blocks: 2048, BlocksProbed: 2048,
			BlocksOK: 900, Probed: 3000, OK: 1200, Best: a.IP, BestRTT: a.RTT}},
		Finalists: []engine.Finalist{a, b, c},
		Best:      []engine.Finalist{a, b},
		Warnings:  []string{"something odd"},
	}
}

func TestTable(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteTable(&buf, sample(), true); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"cfscan smart", "seed 99", "5.160.1.2 (IR)", "SNI example.com", "1 hiccup(s)", "concurrency settled at 72",
		"104.16.1.7", "FRA", "PROTO", "h2", "42ms", "38.2", "120ms", "87.1", "AMS*", "10%",
		"Rejected finalists", "connection hold failed", "104.16.0.0/13",
		"funnel  bootstrap 192→150 · sweep 5956→2331 · finals 3→2",
		"best    104.16.1.7,172.64.9.9", "warning: something odd", "timeout 3000",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q\n%s", want, out)
		}
	}
}

func TestTableEmpty(t *testing.T) {
	r := sample()
	r.Best, r.Finalists, r.Partial = nil, nil, true
	var buf bytes.Buffer
	if err := WriteTable(&buf, r, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "No address passed") || !strings.Contains(buf.String(), "interrupted") {
		t.Fatal(buf.String())
	}
}

func TestIPs(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteIPs(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "104.16.1.7\n172.64.9.9\n" {
		t.Fatalf("got %q", buf.String())
	}
}

func TestCSV(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCSV(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 || rows[0][0] != "rank" {
		t.Fatalf("rows = %v", rows)
	}
	if rows[1][0] != "1" || rows[1][1] != "104.16.1.7" || rows[1][12] != "38.21" || rows[1][14] != "120" {
		t.Errorf("row 1 = %v", rows[1])
	}
	if rows[2][12] != "" || rows[3][0] != "" || rows[3][16] == "" {
		t.Errorf("unmeasured/rejected rows wrong: %v / %v", rows[2], rows[3])
	}
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	best := got["best"].([]any)
	if len(best) != 2 {
		t.Fatalf("best = %v", best)
	}
	first := best[0].(map[string]any)
	if first["ip"] != "104.16.1.7" || first["rtt_ms"] != 42.0 || first["rank"] != 1.0 || first["down_mbps"] != 38.21 {
		t.Errorf("first = %v", first)
	}
	second := best[1].(map[string]any)
	if second["down_mbps"] != nil || second["origin_ms"] != nil {
		t.Errorf("unmeasured values should be null: %v", second)
	}
	if got["network"].(map[string]any)["location"] != "IR" || got["seed"] != 99.0 {
		t.Errorf("header fields: %v", got)
	}
}

func TestWriteDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	paths, err := WriteDir(dir, sample())
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 3 {
		t.Fatalf("paths = %v", paths)
	}
	b, err := os.ReadFile(filepath.Join(dir, "best.txt"))
	if err != nil || string(b) != "104.16.1.7\n172.64.9.9\n" {
		t.Fatalf("best.txt = %q, %v", b, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 3 {
		t.Errorf("leftover temporary files: %v", entries)
	}
}

func TestParseFormat(t *testing.T) {
	for _, s := range []string{"table", "IPS", " csv ", "json"} {
		if _, err := ParseFormat(s); err != nil {
			t.Errorf("ParseFormat(%q) = %v", s, err)
		}
	}
	if _, err := ParseFormat("xml"); err == nil {
		t.Error("xml accepted")
	}
}

func TestMsFormatting(t *testing.T) {
	cases := map[time.Duration]string{
		0:                       "0ms",
		2500 * time.Microsecond: "2.5ms",
		42 * time.Millisecond:   "42ms",
		1234 * time.Millisecond: "1234ms",
		12 * time.Second:        "12s",
	}
	for d, want := range cases {
		if got := ms(d); got != want {
			t.Errorf("ms(%v) = %q, want %q", d, got, want)
		}
	}
}
