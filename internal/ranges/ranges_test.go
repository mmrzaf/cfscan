package ranges

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestCloudflareSnapshot(t *testing.T) {
	ps := Cloudflare()
	if len(ps) != 15 {
		t.Fatalf("embedded list has %d prefixes, want 15", len(ps))
	}
	s, err := NewSpace(ps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := s.NumBlocks(), 5956; got != want {
		t.Errorf("NumBlocks = %d, want %d", got, want)
	}
	if got, want := s.NumHosts(), 5956*254; got != want {
		t.Errorf("NumHosts = %d, want %d", got, want)
	}
}

func TestParse(t *testing.T) {
	in := `
# comment
104.16.0.0/13   # trailing comment
1.2.3.4
10.0.0.77/24
`
	ps, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"104.16.0.0/13", "1.2.3.4/32", "10.0.0.0/24"}
	if len(ps) != len(want) {
		t.Fatalf("got %v, want %v", ps, want)
	}
	for i := range want {
		if ps[i].String() != want[i] {
			t.Errorf("prefix %d = %s, want %s", i, ps[i], want[i])
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{"2606:4700::/32", "300.1.1.1", "1.2.3.0/33", "hello"} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", in)
		}
	}
	_, err := Parse(strings.NewReader("1.1.1.1\nbad"))
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("error %v does not name the line", err)
	}
}

func TestParseList(t *testing.T) {
	ps, err := ParseList("1.1.1.0/24, 2.2.2.2  3.3.3.0/30")
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 3 {
		t.Fatalf("got %d prefixes, want 3", len(ps))
	}
}

func mustList(t *testing.T, s string) []netip.Prefix {
	t.Helper()
	ps, err := ParseList(s)
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func TestSpaceSkipsNetworkAndBroadcast(t *testing.T) {
	s, err := NewSpace(mustList(t, "10.0.0.0/23"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.NumBlocks() != 2 || s.NumHosts() != 508 {
		t.Fatalf("blocks=%d hosts=%d, want 2 and 508", s.NumBlocks(), s.NumHosts())
	}
	if got := s.Host(0).String(); got != "10.0.0.1" {
		t.Errorf("first host = %s", got)
	}
	if got := s.Host(253).String(); got != "10.0.0.254" {
		t.Errorf("host 253 = %s", got)
	}
	if got := s.Host(254).String(); got != "10.0.1.1" {
		t.Errorf("host 254 = %s", got)
	}
	if got := s.Host(507).String(); got != "10.0.1.254" {
		t.Errorf("last host = %s", got)
	}
}

func TestSpaceExclude(t *testing.T) {
	s, err := NewSpace(mustList(t, "10.0.0.0/22"), mustList(t, "10.0.1.0/24, 10.0.2.100/30"))
	if err != nil {
		t.Fatal(err)
	}
	if s.NumBlocks() != 3 {
		t.Fatalf("blocks = %d, want 3", s.NumBlocks())
	}
	if s.NumHosts() != 254*3-4 {
		t.Fatalf("hosts = %d, want %d", s.NumHosts(), 254*3-4)
	}
	for _, h := range s.Hosts() {
		if h.String() == "10.0.2.101" || netip.MustParsePrefix("10.0.1.0/24").Contains(h) {
			t.Fatalf("excluded address %s present", h)
		}
	}
	b := s.Block(netip.MustParseAddr("10.0.2.9"))
	if b == nil || b.Size() != 250 || b.Has(100) || !b.Has(99) || !b.Has(104) {
		t.Fatalf("split block wrong: %+v", b)
	}
	if s.Block(netip.MustParseAddr("10.0.1.9")) != nil {
		t.Error("excluded block still present")
	}
}

func TestSpaceOverlapAndSmallPrefixes(t *testing.T) {
	s, err := NewSpace(mustList(t, "10.0.0.0/24, 10.0.0.128/25, 10.0.0.5, 10.9.9.0"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.NumBlocks() != 1 || s.NumHosts() != 254 {
		t.Fatalf("blocks=%d hosts=%d, want 1 and 254", s.NumBlocks(), s.NumHosts())
	}
	if len(s.Prefixes()) != 4 {
		t.Errorf("prefixes = %v", s.Prefixes())
	}
}

func TestSpaceEmpty(t *testing.T) {
	if _, err := NewSpace(mustList(t, "10.0.0.0/24"), mustList(t, "10.0.0.0/16")); !errors.Is(err, ErrEmpty) {
		t.Fatalf("err = %v, want ErrEmpty", err)
	}
}

func TestSpaceWholeInternetEdges(t *testing.T) {
	s, err := NewSpace(mustList(t, "255.255.255.0/24, 0.0.0.0/24"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.NumHosts() != 508 || s.Host(507).String() != "255.255.255.254" {
		t.Fatalf("hosts=%d last=%s", s.NumHosts(), s.Host(507))
	}
}

func TestBlockOctet(t *testing.T) {
	var b Block
	for _, h := range []uint8{1, 63, 64, 127, 128, 200, 254} {
		b.set(h)
	}
	want := []uint8{1, 63, 64, 127, 128, 200, 254}
	if b.Size() != len(want) {
		t.Fatalf("size %d", b.Size())
	}
	for i, w := range want {
		if got := b.Octet(i); got != w {
			t.Errorf("Octet(%d) = %d, want %d", i, got, w)
		}
	}
}

func TestU32RoundTrip(t *testing.T) {
	a := netip.MustParseAddr("104.16.123.45")
	if got := FromU32(U32(a)); got != a {
		t.Fatalf("round trip %s -> %s", a, got)
	}
}

func BenchmarkCloudflareSpace(b *testing.B) {
	ps := Cloudflare()
	for range b.N {
		if _, err := NewSpace(ps, nil); err != nil {
			b.Fatal(err)
		}
	}
}
