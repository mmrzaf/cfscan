// Package ranges knows Cloudflare's published IPv4 ranges and turns sets of
// CIDR prefixes into a scannable address space made of /24 blocks.
package ranges

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"unicode"
)

// SourceURL is where Cloudflare publishes its IPv4 edge ranges.
const SourceURL = "https://www.cloudflare.com/ips-v4"

//go:embed cloudflare-v4.txt
var embedded string

// Cloudflare returns the embedded snapshot of Cloudflare's IPv4 ranges.
func Cloudflare() []netip.Prefix {
	p, err := Parse(strings.NewReader(embedded))
	if err != nil {
		panic("ranges: embedded list is invalid: " + err.Error())
	}
	return p
}

// Parse reads one IPv4 prefix or address per line. Blank lines and text after
// '#' are ignored; bare addresses are treated as /32.
func Parse(r io.Reader) ([]netip.Prefix, error) {
	var out []netip.Prefix
	sc := bufio.NewScanner(r)
	for line := 1; sc.Scan(); line++ {
		s := sc.Text()
		if i := strings.IndexByte(s, '#'); i >= 0 {
			s = s[:i]
		}
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		out = append(out, p)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ParseList parses prefixes or addresses separated by commas and/or spaces.
func ParseList(s string) ([]netip.Prefix, error) {
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	out := make([]netip.Prefix, 0, len(fields))
	for _, f := range fields {
		p, err := ParsePrefix(f)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// ParsePrefix parses "a.b.c.d/n" or a bare "a.b.c.d" (as /32). Host bits are
// cleared, so "1.2.3.4/24" becomes "1.2.3.0/24".
func ParsePrefix(s string) (netip.Prefix, error) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid IP address %q", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%q is not IPv4 (only IPv4 is supported)", s)
	}
	return p.Masked(), nil
}

// Fetch downloads the current list from Cloudflare using c.
func Fetch(ctx context.Context, c *http.Client) ([]netip.Prefix, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, SourceURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", SourceURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: unexpected status %s", SourceURL, resp.Status)
	}
	ps, err := Parse(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", SourceURL, err)
	}
	if len(ps) < 5 {
		return nil, fmt.Errorf("fetch %s: suspiciously short list (%d prefixes)", SourceURL, len(ps))
	}
	return ps, nil
}

// U32 returns the IPv4 address a as a big-endian integer.
func U32(a netip.Addr) uint32 {
	b := a.Unmap().As4()
	return binary.BigEndian.Uint32(b[:])
}

// FromU32 is the inverse of U32.
func FromU32(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}
