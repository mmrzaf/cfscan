package cli

import (
	"flag"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"cfscan/internal/ranges"
)

func runRanges(args []string, e env) int {
	fs := flag.NewFlagSet("cfscan ranges", flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	fetch := fs.Bool("fetch", false, "")
	plain := fs.Bool("plain", false, "")
	pos, code, ok := parse(fs, args, rangesUsage, e)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		errorf(e, "ranges takes no arguments")
		return exitUsage
	}

	builtin := ranges.Cloudflare()
	list := builtin
	source := "built-in snapshot"
	if *fetch {
		live, err := fetchRanges()
		if err != nil {
			errorf(e, "%v", err)
			return exitError
		}
		list, source = live, ranges.SourceURL
	}

	if *plain {
		for _, p := range list {
			fmt.Fprintln(e.stdout, p)
		}
		return exitOK
	}

	fmt.Fprintf(e.stdout, "Cloudflare IPv4 ranges (%s)\n\n", source)
	rows := [][]string{{"PREFIX", "/24 BLOCKS", "ADDRESSES"}}
	totalBlocks, totalHosts := 0, 0
	for _, p := range list {
		sp, err := ranges.NewSpace([]netip.Prefix{p}, nil)
		if err != nil {
			continue
		}
		totalBlocks += sp.NumBlocks()
		totalHosts += sp.NumHosts()
		rows = append(rows, []string{p.String(), strconv.Itoa(sp.NumBlocks()), strconv.Itoa(sp.NumHosts())})
	}
	rows = append(rows, []string{"total", strconv.Itoa(totalBlocks), strconv.Itoa(totalHosts)})
	writeGrid(e, rows)

	if *fetch {
		added, removed := diff(builtin, list)
		switch {
		case len(added) == 0 && len(removed) == 0:
			fmt.Fprintln(e.stdout, "\nThe built-in snapshot is up to date.")
		default:
			fmt.Fprintln(e.stdout, "\nThe built-in snapshot differs from the live list (scan with --fetch-ranges to use it):")
			for _, p := range added {
				fmt.Fprintf(e.stdout, "  + %s\n", p)
			}
			for _, p := range removed {
				fmt.Fprintf(e.stdout, "  - %s\n", p)
			}
		}
	}
	return exitOK
}

func diff(old, cur []netip.Prefix) (added, removed []netip.Prefix) {
	in := func(p netip.Prefix, list []netip.Prefix) bool {
		for _, q := range list {
			if q == p {
				return true
			}
		}
		return false
	}
	for _, p := range cur {
		if !in(p, old) {
			added = append(added, p)
		}
	}
	for _, p := range old {
		if !in(p, cur) {
			removed = append(removed, p)
		}
	}
	return added, removed
}

// writeGrid prints a left-aligned first column and right-aligned numbers.
func writeGrid(e env, rows [][]string) {
	widths := make([]int, len(rows[0]))
	for _, r := range rows {
		for i, c := range r {
			widths[i] = max(widths[i], len(c))
		}
	}
	for _, r := range rows {
		var b strings.Builder
		for i, c := range r {
			if i == 0 {
				b.WriteString(c + strings.Repeat(" ", widths[i]-len(c)))
			} else {
				b.WriteString("  " + strings.Repeat(" ", widths[i]-len(c)) + c)
			}
		}
		fmt.Fprintln(e.stdout, b.String())
	}
}
