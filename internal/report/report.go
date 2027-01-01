// Package report renders scan results as a terminal table, a plain address
// list, CSV or JSON, and writes them to a directory.
package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"cfscan/internal/engine"
)

// Format is an output format.
type Format string

// Output formats.
const (
	Table Format = "table"
	IPs   Format = "ips"
	CSV   Format = "csv"
	JSON  Format = "json"
)

// ParseFormat parses an output format name.
func ParseFormat(s string) (Format, error) {
	switch f := Format(strings.ToLower(strings.TrimSpace(s))); f {
	case Table, IPs, CSV, JSON:
		return f, nil
	}
	return "", fmt.Errorf("unknown format %q (want table, ips, csv or json)", s)
}

// Write renders r in format f.
func Write(w io.Writer, f Format, r *engine.Result, verbose bool) error {
	switch f {
	case IPs:
		return WriteIPs(w, r)
	case CSV:
		return WriteCSV(w, r)
	case JSON:
		return WriteJSON(w, r)
	}
	return WriteTable(w, r, verbose)
}

// WriteIPs writes the recommended addresses, one per line.
func WriteIPs(w io.Writer, r *engine.Result) error {
	for _, f := range r.Best {
		if _, err := fmt.Fprintln(w, f.IP); err != nil {
			return err
		}
	}
	return nil
}

// WriteTable writes a human-readable report.
func WriteTable(w io.Writer, r *engine.Result, verbose bool) error {
	ew := &errWriter{w: w}
	title := fmt.Sprintf("cfscan %s", r.Mode)
	if r.Partial {
		title += " (interrupted: partial results)"
	}
	fmt.Fprintf(ew, "%s · %s · seed %d\n", title, dur(r.Elapsed), r.Seed)
	netDesc := "unknown"
	if r.Network.ClientIP != "" {
		netDesc = fmt.Sprintf("%s (%s)", r.Network.ClientIP, orDash(r.Network.Location))
	}
	fmt.Fprintf(ew, "network %s · SNI %s · probe timeout %s", netDesc, r.SNI, dur(r.Timeout))
	if r.Concurrency > 0 {
		fmt.Fprintf(ew, " · concurrency settled at %d", r.Concurrency)
	}
	if r.Hiccups > 0 || r.Congestion > 0 {
		fmt.Fprintf(ew, "\nnetwork handled: %d hiccup(s), %d congestion signal(s)", r.Hiccups, r.Congestion)
	}
	fmt.Fprintln(ew)
	fmt.Fprintln(ew)

	if len(r.Best) == 0 {
		fmt.Fprintln(ew, "No address passed every check.")
	} else {
		writeFinalists(ew, r.Best, true)
	}

	if verbose {
		var rejected []engine.Finalist
		for _, f := range r.Finalists {
			if f.Rejected != "" {
				rejected = append(rejected, f)
			}
		}
		if len(rejected) > 0 {
			fmt.Fprintln(ew, "\nRejected finalists:")
			rows := make([][]string, 0, len(rejected))
			for _, f := range rejected {
				rows = append(rows, []string{f.IP.String(), orDash(f.Colo), f.Rejected})
			}
			writeGrid(ew, rows, map[int]bool{0: true, 1: true, 2: true})
		}
		if len(r.Ranges) > 0 {
			fmt.Fprintln(ew, "\nRanges:")
			rows := make([][]string, 0, 1+len(r.Ranges))
			rows = append(rows, []string{"PREFIX", "/24s", "PROBED", "WORKING", "PROBES", "OK", "BEST", "RTT"})
			for _, rs := range r.Ranges {
				best, rtt := "-", "-"
				if rs.Best.IsValid() {
					best, rtt = rs.Best.String(), ms(rs.BestRTT)
				}
				rows = append(rows, []string{
					rs.Prefix.String(), strconv.Itoa(rs.Blocks), strconv.Itoa(rs.BlocksProbed),
					strconv.Itoa(rs.BlocksOK), strconv.Itoa(rs.Probed), fmt.Sprintf("%.0f%%", pct(rs.OK, rs.Probed)), best, rtt,
				})
			}
			writeGrid(ew, rows, map[int]bool{0: true, 6: true})
		}
		if len(r.Stages) > 0 {
			fmt.Fprintln(ew, "\nStages:")
			rows := make([][]string, 0, 1+len(r.Stages))
			rows = append(rows, []string{"STAGE", "PROBED", "OK", "TIME", "FAILURES"})
			for _, s := range r.Stages {
				rows = append(rows, []string{s.Name, strconv.Itoa(s.Probed), strconv.Itoa(s.OK), dur(s.Elapsed), failures(s.Failures)})
			}
			writeGrid(ew, rows, map[int]bool{0: true, 4: true})
		}
		if len(r.Canaries) > 0 {
			fmt.Fprintf(ew, "\ncanaries %s\n", join(r.Canaries))
		}
	}

	fmt.Fprintf(ew, "\nfunnel  %s\n", funnel(r))
	if len(r.Best) > 0 {
		ips := make([]string, len(r.Best))
		for i, f := range r.Best {
			ips[i] = f.IP.String()
		}
		fmt.Fprintf(ew, "best    %s\n", strings.Join(ips, ","))
	}
	for _, msg := range r.Warnings {
		fmt.Fprintf(ew, "warning: %s\n", msg)
	}
	return ew.err
}

func writeFinalists(w io.Writer, fs []engine.Finalist, legend bool) {
	origin, speed, varied := false, false, false
	for _, f := range fs {
		origin = origin || f.Origin > 0
		speed = speed || f.Down >= 0 || f.Up >= 0
		varied = varied || (!f.ColoStable && f.Rounds > 0)
	}
	proto := false
	for _, f := range fs {
		proto = proto || f.Proto != ""
	}
	cols := []string{"#", "IP", "COLO"}
	left := map[int]bool{1: true, 2: true}
	if proto {
		cols = append(cols, "PROTO")
		left[3] = true
	}
	cols = append(cols, "RTT", "P90", "JITTER", "LOSS")
	if speed {
		cols = append(cols, "DOWN", "UP")
	}
	if origin {
		cols = append(cols, "ORIGIN")
	}
	cols = append(cols, "SCORE")
	rows := make([][]string, 0, 1+len(fs))
	rows = append(rows, cols)
	for i, f := range fs {
		colo := orDash(f.Colo)
		if !f.ColoStable && f.Rounds > 0 {
			colo += "*"
		}
		row := []string{strconv.Itoa(i + 1), f.IP.String(), colo}
		if proto {
			row = append(row, shortProto(f.Proto))
		}
		row = append(row, ms(f.RTT))
		if f.Rounds == 0 {
			row = append(row, "-", "-", "-")
		} else {
			row = append(row, ms(f.P90), ms(f.Jitter), fmt.Sprintf("%.0f%%", 100*f.Loss))
		}
		if speed {
			row = append(row, mbps(f.Down), mbps(f.Up))
		}
		if origin {
			row = append(row, msOrDash(f.Origin))
		}
		row = append(row, fmt.Sprintf("%.1f", f.Score))
		rows = append(rows, row)
	}
	writeGrid(w, rows, left)
	if legend {
		notes := []string{"RTT = TCP connect time (one network round trip)"}
		if speed {
			notes = append(notes, "DOWN/UP in Mbit/s")
		}
		if origin {
			notes = append(notes, "ORIGIN = time to first byte from your origin")
		}
		if varied {
			notes = append(notes, "* = colo varied between rounds")
		}
		fmt.Fprintln(w)
		line := ""
		for _, n := range notes {
			if line != "" && len(line)+len(n)+3 > 100 {
				fmt.Fprintln(w, line)
				line = ""
			}
			if line != "" {
				line += " · "
			}
			line += n
		}
		fmt.Fprintln(w, line)
	}
}

// writeGrid prints rows as aligned columns with a leading space and two
// spaces between columns; columns in left are left-aligned, the rest right.
func writeGrid(w io.Writer, rows [][]string, left map[int]bool) {
	var widths []int
	for _, r := range rows {
		for i, c := range r {
			if i >= len(widths) {
				widths = append(widths, 0)
			}
			widths[i] = max(widths[i], utf8.RuneCountInString(c))
		}
	}
	for _, r := range rows {
		var b strings.Builder
		for i, c := range r {
			pad := strings.Repeat(" ", widths[i]-utf8.RuneCountInString(c))
			b.WriteString("  ")
			if left[i] {
				b.WriteString(c)
				if i < len(r)-1 {
					b.WriteString(pad)
				}
			} else {
				b.WriteString(pad)
				b.WriteString(c)
			}
		}
		fmt.Fprintln(w, b.String()[1:])
	}
}

// funnel summarizes how the candidate pool narrowed, e.g.
// "sweep 5956→2331 · confirm 2000→1604 · finals 30→24".
func funnel(r *engine.Result) string {
	type agg struct {
		name      string
		probed, k int
	}
	var order []*agg
	idx := map[string]*agg{}
	for _, s := range r.Stages {
		a := idx[s.Name]
		if a == nil {
			a = &agg{name: s.Name}
			idx[s.Name] = a
			order = append(order, a)
		}
		a.probed += s.Probed
		a.k += s.OK
	}
	var parts []string
	for _, a := range order {
		parts = append(parts, fmt.Sprintf("%s %d→%d", a.name, a.probed, a.k))
	}
	if n := len(r.Finalists); n > 0 {
		passed := 0
		for _, f := range r.Finalists {
			if f.Rejected == "" {
				passed++
			}
		}
		parts = append(parts, fmt.Sprintf("finals %d→%d", n, passed))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " · ")
}

// WriteCSV writes every finalist as CSV.
func WriteCSV(w io.Writer, r *engine.Result) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{
		"rank", "ip", "colo", "colo_stable", "rtt_ms", "p90_ms", "jitter_ms", "ttfb_ms",
		"loss", "rounds", "proto", "hold", "down_mbps", "up_mbps", "origin_ms", "score", "rejected", "note",
	})
	rank := ranks(r)
	for _, f := range r.Finalists {
		rk := ""
		if n, ok := rank[f.IP]; ok {
			rk = strconv.Itoa(n)
		}
		_ = cw.Write([]string{
			rk, f.IP.String(), f.Colo, strconv.FormatBool(f.ColoStable),
			num(msf(f.RTT)), num(msf(f.P90)), num(msf(f.Jitter)), num(msf(f.TTFB)),
			num(f.Loss), strconv.Itoa(f.Rounds), f.Proto, f.Hold,
			optNum(f.Down), optNum(f.Up), optNum(originMs(f.Origin)), num(f.Score), f.Rejected, f.SpeedNote,
		})
	}
	cw.Flush()
	return cw.Error()
}

type jsonFinalist struct {
	Rank       int      `json:"rank,omitempty"`
	IP         string   `json:"ip"`
	Colo       string   `json:"colo,omitempty"`
	ColoStable bool     `json:"colo_stable"`
	RTTMs      float64  `json:"rtt_ms"`
	P90Ms      float64  `json:"p90_ms"`
	JitterMs   float64  `json:"jitter_ms"`
	TTFBMs     float64  `json:"ttfb_ms"`
	Loss       float64  `json:"loss"`
	Rounds     int      `json:"rounds"`
	Proto      string   `json:"proto,omitempty"`
	Hold       string   `json:"hold,omitempty"`
	DownMbps   *float64 `json:"down_mbps"`
	UpMbps     *float64 `json:"up_mbps"`
	SpeedNote  string   `json:"speed_note,omitempty"`
	OriginMs   *float64 `json:"origin_ms"`
	Score      float64  `json:"score"`
	Rejected   string   `json:"rejected,omitempty"`
}

type jsonStage struct {
	Name     string         `json:"name"`
	Probed   int            `json:"probed"`
	OK       int            `json:"ok"`
	Seconds  float64        `json:"seconds"`
	Failures map[string]int `json:"failures,omitempty"`
}

type jsonRange struct {
	Prefix       string   `json:"prefix"`
	Blocks       int      `json:"blocks"`
	BlocksProbed int      `json:"blocks_probed"`
	BlocksOK     int      `json:"blocks_ok"`
	Probed       int      `json:"probed"`
	OK           int      `json:"ok"`
	Best         string   `json:"best,omitempty"`
	BestRTTMs    *float64 `json:"best_rtt_ms,omitempty"`
}

type jsonResult struct {
	Mode        string         `json:"mode"`
	SNI         string         `json:"sni"`
	Started     time.Time      `json:"started"`
	Seconds     float64        `json:"seconds"`
	Seed        uint64         `json:"seed"`
	Partial     bool           `json:"partial"`
	Network     engine.Network `json:"network"`
	Canaries    []string       `json:"canaries"`
	Hiccups     int            `json:"hiccups"`
	Congestion  int            `json:"congestion"`
	Concurrency int            `json:"concurrency"`
	BaselineMs  float64        `json:"baseline_handshake_ms"`
	TimeoutMs   float64        `json:"probe_timeout_ms"`
	Best        []jsonFinalist `json:"best"`
	Finalists   []jsonFinalist `json:"finalists"`
	Stages      []jsonStage    `json:"stages"`
	Ranges      []jsonRange    `json:"ranges,omitempty"`
	Warnings    []string       `json:"warnings,omitempty"`
}

// WriteJSON writes the full result as indented JSON.
func WriteJSON(w io.Writer, r *engine.Result) error {
	rank := ranks(r)
	conv := func(fs []engine.Finalist) []jsonFinalist {
		out := make([]jsonFinalist, 0, len(fs))
		for _, f := range fs {
			out = append(out, jsonFinalist{
				Rank: rank[f.IP], IP: f.IP.String(), Colo: f.Colo, ColoStable: f.ColoStable,
				RTTMs: msf(f.RTT), P90Ms: msf(f.P90), JitterMs: msf(f.Jitter), TTFBMs: msf(f.TTFB),
				Loss: round3(f.Loss), Rounds: f.Rounds, Proto: f.Proto, Hold: f.Hold,
				DownMbps: opt(f.Down), UpMbps: opt(f.Up), SpeedNote: f.SpeedNote, OriginMs: opt(originMs(f.Origin)),
				Score: round3(f.Score), Rejected: f.Rejected,
			})
		}
		return out
	}
	out := jsonResult{
		Mode: string(r.Mode), SNI: r.SNI, Started: r.Started, Seconds: round3(r.Elapsed.Seconds()),
		Seed: r.Seed, Partial: r.Partial, Network: r.Network, Hiccups: r.Hiccups,
		Congestion: r.Congestion, Concurrency: r.Concurrency, BaselineMs: msf(r.Baseline),
		TimeoutMs: msf(r.Timeout), Best: conv(r.Best), Finalists: conv(r.Finalists),
		Canaries: []string{}, Stages: []jsonStage{}, Warnings: r.Warnings,
	}
	for _, c := range r.Canaries {
		out.Canaries = append(out.Canaries, c.String())
	}
	for _, s := range r.Stages {
		out.Stages = append(out.Stages, jsonStage{Name: s.Name, Probed: s.Probed, OK: s.OK, Seconds: round3(s.Elapsed.Seconds()), Failures: s.Failures})
	}
	for _, rs := range r.Ranges {
		jr := jsonRange{Prefix: rs.Prefix.String(), Blocks: rs.Blocks, BlocksProbed: rs.BlocksProbed, BlocksOK: rs.BlocksOK, Probed: rs.Probed, OK: rs.OK}
		if rs.Best.IsValid() {
			jr.Best = rs.Best.String()
			v := msf(rs.BestRTT)
			jr.BestRTTMs = &v
		}
		out.Ranges = append(out.Ranges, jr)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// WriteDir writes best.txt, results.csv and results.json into dir, creating
// it if needed, and returns the paths written.
func WriteDir(dir string, r *engine.Result) ([]string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	files := []struct {
		name  string
		write func(io.Writer, *engine.Result) error
	}{
		{"best.txt", WriteIPs},
		{"results.csv", WriteCSV},
		{"results.json", WriteJSON},
	}
	var paths []string
	for _, f := range files {
		p := filepath.Join(dir, f.name)
		if err := writeFile(p, func(w io.Writer) error { return f.write(w, r) }); err != nil {
			return paths, err
		}
		paths = append(paths, p)
	}
	return paths, nil
}

// writeFile writes through a temporary file and renames it into place, so a
// crash never leaves a truncated result behind.
func writeFile(path string, write func(io.Writer) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".cfscan-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := write(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func ranks(r *engine.Result) map[netip.Addr]int {
	m := make(map[netip.Addr]int, len(r.Best))
	for i, f := range r.Best {
		m[f.IP] = i + 1
	}
	return m
}

type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	e.err = err
	return n, err
}

func ms(d time.Duration) string {
	switch {
	case d <= 0:
		return "0ms"
	case d < 10*time.Millisecond:
		return fmt.Sprintf("%.1fms", float64(d)/float64(time.Millisecond))
	case d < 10*time.Second:
		return fmt.Sprintf("%dms", d.Round(time.Millisecond).Milliseconds())
	}
	return dur(d)
}

// shortProto turns "HTTP/2.0" into "h2" and "HTTP/1.1" into "h1.1".
func shortProto(p string) string {
	switch p {
	case "":
		return "-"
	case "HTTP/2.0":
		return "h2"
	}
	return "h" + strings.TrimPrefix(p, "HTTP/")
}

func msOrDash(d time.Duration) string {
	if d <= 0 {
		return "-"
	}
	return ms(d)
}

func dur(d time.Duration) string {
	switch {
	case d >= time.Minute:
		return d.Round(time.Second).String()
	case d >= time.Second:
		return d.Round(100 * time.Millisecond).String()
	}
	return d.Round(time.Millisecond).String()
}

func mbps(v float64) string {
	if v < 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f", v)
}

func msf(d time.Duration) float64 { return round3(float64(d) / float64(time.Millisecond)) }

func originMs(d time.Duration) float64 {
	if d <= 0 {
		return -1
	}
	return msf(d)
}

func round3(v float64) float64 { return math.Round(v*1000) / 1000 }

func opt(v float64) *float64 {
	if v < 0 {
		return nil
	}
	v = round3(v)
	return &v
}

func num(v float64) string { return strconv.FormatFloat(round3(v), 'f', -1, 64) }

func optNum(v float64) string {
	if v < 0 {
		return ""
	}
	return num(v)
}

func pct(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return 100 * float64(a) / float64(b)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func join(ips []netip.Addr) string {
	parts := make([]string, len(ips))
	for i, ip := range ips {
		parts[i] = ip.String()
	}
	return strings.Join(parts, ", ")
}

func failures(m map[string]int) string {
	if len(m) == 0 {
		return "-"
	}
	s := engine.StageStat{Failures: m}
	return s.TopFailures(4)
}
