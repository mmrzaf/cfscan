package score

import (
	"net/netip"
)

// Pick returns up to n items from ranked (best first), keeping at most per24
// items from any one /24 and at most per16 from any one /16 (0 = no limit).
//
// If an ISP filters a prefix tomorrow, every address in it dies together; a
// spread-out list keeps some fallbacks alive. The /16 limit is a preference,
// not a rule: if honouring it would leave the list short, it is relaxed
// before any worse-spread list is returned. The /24 limit is always honoured.
func Pick[T any](ranked []T, addr func(T) netip.Addr, n, per24, per16 int) []T {
	if n <= 0 {
		return nil
	}
	out := make([]T, 0, min(n, len(ranked)))
	used := make([]bool, len(ranked))
	c24 := map[uint32]int{}
	c16 := map[uint32]int{}

	pass := func(limit16 int) {
		for i, it := range ranked {
			if len(out) == n {
				return
			}
			if used[i] {
				continue
			}
			k := key(addr(it))
			if per24 > 0 && c24[k>>8] >= per24 {
				continue
			}
			if limit16 > 0 && c16[k>>16] >= limit16 {
				continue
			}
			used[i] = true
			c24[k>>8]++
			c16[k>>16]++
			out = append(out, it)
		}
	}
	pass(per16)
	if len(out) < n && per16 > 0 {
		pass(0)
		// Keep the list ordered by rank after the relaxed pass.
		out = reorder(ranked, used, n)
	}
	return out
}

func reorder[T any](ranked []T, used []bool, n int) []T {
	out := make([]T, 0, n)
	for i, it := range ranked {
		if used[i] {
			out = append(out, it)
		}
	}
	return out
}

func key(a netip.Addr) uint32 {
	b := a.Unmap().As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}
