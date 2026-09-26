package ranges

import (
	"errors"
	"math/bits"
	"net/netip"
	"slices"
	"sort"
)

// Block is the in-scope part of one /24 network.
//
// Cloudflare announces its space in large prefixes, and ISPs route and filter
// at prefix granularity, so addresses inside one /24 almost always behave
// alike. The scanner therefore reasons about blocks first and individual
// addresses second. Network (.0) and broadcast (.255) addresses are never in
// scope.
type Block struct {
	// Base is the network address of the /24 as a big-endian integer.
	Base uint32
	// hosts has bit n set when host octet n is in scope.
	hosts [4]uint64
}

// Size returns the number of in-scope hosts.
func (b *Block) Size() int {
	n := 0
	for _, w := range b.hosts {
		n += bits.OnesCount64(w)
	}
	return n
}

// Has reports whether host octet h is in scope.
func (b *Block) Has(h uint8) bool { return b.hosts[h>>6]&(1<<(h&63)) != 0 }

// Octet returns the last octet of the i-th in-scope host, 0 <= i < Size().
func (b *Block) Octet(i int) uint8 {
	for w, word := range b.hosts {
		c := bits.OnesCount64(word)
		if i >= c {
			i -= c
			continue
		}
		for ; ; i-- {
			tz := bits.TrailingZeros64(word)
			if i == 0 {
				return uint8(w*64 + tz)
			}
			word &^= 1 << tz
		}
	}
	panic("ranges: host index out of range")
}

// Host returns the i-th in-scope address, 0 <= i < Size().
func (b *Block) Host(i int) netip.Addr { return FromU32(b.Base | uint32(b.Octet(i))) }

// Prefix returns the /24 containing the block.
func (b *Block) Prefix() netip.Prefix { return netip.PrefixFrom(FromU32(b.Base), 24) }

// Area identifies the /16 the block belongs to. Neighbouring blocks tend to
// share routing, so areas are used to spread load and to share evidence.
func (b *Block) Area() uint32 { return b.Base >> 16 }

// String returns the block's /24 in CIDR notation.
func (b *Block) String() string { return b.Prefix().String() }

func (b *Block) set(h uint8) { b.hosts[h>>6] |= 1 << (h & 63) }

// Space is an ordered, de-duplicated set of blocks.
type Space struct {
	prefixes []netip.Prefix
	blocks   []Block
	offsets  []int // offsets[i] = number of hosts in blocks[:i]
}

// ErrEmpty is returned when no address is left to scan.
var ErrEmpty = errors.New("ranges: no addresses to scan")

// NewSpace builds the address space covered by include minus exclude.
func NewSpace(include, exclude []netip.Prefix) (*Space, error) {
	iv := subtract(merge(spans(include)), merge(spans(exclude)))
	s := &Space{prefixes: dedupe(include)}
	// Spans are merged and sorted, so blocks are created in ascending order
	// and a /24 split by an exclusion is always continued, never duplicated.
	for _, r := range iv {
		for a := uint64(r.lo); a <= uint64(r.hi); a++ {
			oct := uint8(a)
			if oct == 0 || oct == 255 {
				continue
			}
			base := uint32(a) &^ 0xff
			if n := len(s.blocks); n == 0 || s.blocks[n-1].Base != base {
				s.blocks = append(s.blocks, Block{Base: base})
			}
			s.blocks[len(s.blocks)-1].set(oct)
		}
	}
	if len(s.blocks) == 0 {
		return nil, ErrEmpty
	}
	s.offsets = make([]int, len(s.blocks)+1)
	for i := range s.blocks {
		s.offsets[i+1] = s.offsets[i] + s.blocks[i].Size()
	}
	return s, nil
}

// Prefixes returns the de-duplicated include prefixes the space was built from.
func (s *Space) Prefixes() []netip.Prefix { return slices.Clone(s.prefixes) }

// Blocks returns the blocks in ascending address order. The slice is shared;
// callers must not modify it.
func (s *Space) Blocks() []Block { return s.blocks }

// NumBlocks returns the number of blocks.
func (s *Space) NumBlocks() int { return len(s.blocks) }

// NumHosts returns the number of in-scope addresses.
func (s *Space) NumHosts() int { return s.offsets[len(s.blocks)] }

// Host returns the i-th in-scope address in ascending order, 0 <= i < NumHosts().
func (s *Space) Host(i int) netip.Addr {
	b := sort.Search(len(s.blocks), func(k int) bool { return s.offsets[k+1] > i })
	return s.blocks[b].Host(i - s.offsets[b])
}

// Hosts returns every in-scope address in ascending order.
func (s *Space) Hosts() []netip.Addr {
	out := make([]netip.Addr, 0, s.NumHosts())
	for i := range s.blocks {
		b := &s.blocks[i]
		for k := range b.Size() {
			out = append(out, b.Host(k))
		}
	}
	return out
}

// Block returns the block containing a, or nil.
func (s *Space) Block(a netip.Addr) *Block {
	base := U32(a) &^ 0xff
	i := sort.Search(len(s.blocks), func(k int) bool { return s.blocks[k].Base >= base })
	if i < len(s.blocks) && s.blocks[i].Base == base {
		return &s.blocks[i]
	}
	return nil
}

type span struct{ lo, hi uint32 }

func spans(ps []netip.Prefix) []span {
	out := make([]span, 0, len(ps))
	for _, p := range ps {
		p = p.Masked()
		lo := U32(p.Addr())
		size := uint64(1) << (32 - p.Bits())
		out = append(out, span{lo, uint32(uint64(lo) + size - 1)})
	}
	return out
}

func merge(in []span) []span {
	if len(in) == 0 {
		return nil
	}
	s := slices.Clone(in)
	slices.SortFunc(s, func(a, b span) int {
		switch {
		case a.lo < b.lo:
			return -1
		case a.lo > b.lo:
			return 1
		}
		return 0
	})
	out := []span{s[0]}
	for _, r := range s[1:] {
		last := &out[len(out)-1]
		if uint64(r.lo) <= uint64(last.hi)+1 {
			last.hi = max(last.hi, r.hi)
			continue
		}
		out = append(out, r)
	}
	return out
}

// subtract removes ex from in; both must be merged.
func subtract(in, ex []span) []span {
	var out []span
	j := 0
	for _, r := range in {
		lo := uint64(r.lo)
		hi := uint64(r.hi)
		for j < len(ex) && uint64(ex[j].hi) < lo {
			j++
		}
		for k := j; k < len(ex) && uint64(ex[k].lo) <= hi; k++ {
			if uint64(ex[k].lo) > lo {
				out = append(out, span{uint32(lo), ex[k].lo - 1})
			}
			lo = uint64(ex[k].hi) + 1
			if lo > hi {
				break
			}
		}
		if lo <= hi {
			out = append(out, span{uint32(lo), uint32(hi)})
		}
	}
	return out
}

func dedupe(ps []netip.Prefix) []netip.Prefix {
	seen := make(map[netip.Prefix]bool, len(ps))
	out := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		p = p.Masked()
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}
