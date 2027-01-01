# cfscan

Finds Cloudflare addresses that work from the network you are on. Go, standard library only, no state. Read [docs/DESIGN.md](docs/DESIGN.md) before changing a stage, a threshold or the concurrency control: most numbers there have a reason.

## Checks

`make test-short` while working, `make check` at the end, `make race` after touching concurrency.

## Rules

- Correct before fast: an address in the final list works for a long-lived tunnel, here and now.
- An address is never blamed for a problem of the user's own link. Canaries decide which it was, and what failed meanwhile is tested again.
- Every number shown is a robust statistic of repeated measurements.
- The /24 is the unit of evidence, and the result is spread across prefixes.
- Order is shuffled and prefixes interleaved: a burst to one prefix looks like a scan.
- No dependencies.
