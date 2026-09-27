# Design notes

This document explains why cfscan works the way it does. The README
describes what it does.

## Goals

1. **Correct results over fast results.** An address in the final list must
   actually work for an XHTTP tunnel on this network, right now.
2. **Efficient enough to run often.** Filtering changes by ISP and by hour;
   a scan you only run once a month is not useful.
3. **Honest measurements.** Every number shown is a robust statistic of
   repeated measurements, and the scanner never blames an address for a
   problem with the user's own link.
4. **No dependencies, no state.** One static binary, standard library only.
   Results go where the user puts them.

## The unit of reasoning is the /24

Cloudflare's 15 IPv4 prefixes contain 5,956 /24s and about 1.5 million
addresses. Routing and most filtering happen per prefix, so addresses in one
/24 are strongly correlated. The scanner therefore:

- samples /24s before addresses (sweep),
- aggregates evidence per /24 (`blockStat`) and per /16 (`area`),
- spends deep, per-address effort only on the best /24s,
- and spreads its final recommendations across /24s and /16s.

It does not assume the correlation is perfect. The deep stage scans every
address of the best /24s, and the finals evaluate addresses, not blocks.

`ranges.Space` represents the scan space as sorted /24 blocks with a 256-bit
host bitmap each (`.0` and `.255` excluded). Include and exclude prefixes are
merged into disjoint spans first, so arbitrary user ranges and exclusions
work. Global host indexing is `O(log n)`, which lets full mode stream a
shuffled order of 1.5M addresses from a 6 MB permutation instead of
materializing addresses.

## The funnel

Each stage costs more per address than the one before and sees fewer
addresses:

| Stage     | Check                     | Attempts | Purpose |
|-----------|---------------------------|----------|---------|
| bootstrap | TCP + TLS                 | 1        | canaries, timeout calibration |
| sweep     | TCP + TLS                 | 1        | find signal in every /24 |
| expand    | TCP + TLS                 | 1        | quick: sample more of the best /16s |
| rescue    | TCP + TLS                 | 1        | second chance for failed /24s in healthy /16s (or for all, if nothing worked) |
| confirm   | trace (TCP+TLS+HTTP)      | 2        | per-/24 reliability, colo, protocol |
| deep      | TCP + TLS                 | 2        | every address of the best /24s |
| verify    | trace                     | 2        | proof the fastest ones really work |
| finals    | trace × rounds, hold, speed, origin | – | ranking |

"Attempts" are retries for failures that were the address's fault. Retries
for failures caused by the network are separate (see below).

The sweep order is shuffled, and the deep stage interleaves /24s, so no
single prefix receives a burst of connections. Bursts look like a scan, and
some filters react to them.

One probe per /24 is cheap but fragile: a single unlucky address can hide a
working /24. Rescue gives failed /24s in mostly-working /16s a second address.
If the sweep found nothing at all (while the canaries prove Cloudflare is
reachable), every /24 gets a second address. If no /24 passes confirmation,
the deep stage falls back to /24s with handshake evidence and lets its own
verification decide.

Block quality for the deep stage is `passRate² × 100ms/(100ms + median RTT) ×
colo factor`. The pass rate is Laplace-smoothed, `(ok+1)/(probed+2)`, so one
lucky probe never outranks nine successes out of ten. At most 3 deep /24s
may come from one /16. That limit is relaxed only if it would leave the set
short.

## Telling "my network" from "this address"

This is the most important reliability feature and the hardest part.

During a sweep most probes fail, so an error rate says nothing about the
user's link. Instead a `canary.Monitor` re-probes a few known-good
addresses, one per /16 so they don't share fate, every 2 seconds. A check
is bad if fewer than half answer, or if their median handshake time exceeds
both `3 × baseline` and `baseline + 150ms`. A check where they answer but
take more than `2 × baseline` (and 50 ms more) signals congestion instead:
no pause, just a gentler backoff (below).

The baseline is measured quietly: the bootstrap probes its sample all at
once for speed, which on a mobile link inflated handshake times 2–4×. So
the chosen canaries are re-measured afterwards, four at a time. From then
on the baseline moves down quickly but up only slowly and only for small
changes. A baseline that followed latency upwards would make congestion
invisible, and that is exactly what real scans on Iranian mobile networks
showed before this was fixed.

- **Degraded windows** start at the *last good check* before the problem
  was seen, because anything that failed after that check may have failed
  because of the network.
- **Settling.** A probe that fails right at the start of an outage can
  finish before any check notices. So the runner does not finalize failures
  immediately. It holds them as suspects until the end of the pass, waits
  until the monitor has completed a check that *started* after the last
  suspect ended (`Settle`), and then re-runs suspects that overlap a
  degraded window. Finals rounds and hold tests are judged the same way.
- **Second opinion.** When the canaries fail, the monitor probes the spares
  and re-probes the canaries at the same time:
  - spares fine, canaries still failing → the canaries got blocked; replace them
  - both fine → a blip that ended while we waited; record a closed window
    (so failures in it are retried) without pausing
  - spares failing too → real outage; pause until two good checks in a row
- **Pausing.** While degraded, workers block before starting new probes.

On top of this, an AIMD controller adjusts concurrency. It grows every
500 ms while the network is healthy and the limiter is saturated. It is cut
to ¾ on congestion and halved on failure (outage, blip or local socket
exhaustion such as EMFILE or EADDRNOTAVAIL), with a 2-second cooldown.
Like TCP's slow-start threshold, it remembers the limit at the last cut and
grows by full steps only below ¾ of it, then by one slot at a time. Without
that memory, real mobile scans regrew from 96 to 192 in four seconds,
overloaded the link, got cut, and repeated this more than 50 times,
stretching a 2½-minute scan to 17 minutes. Local errors are retried and
never count against an address.

## Timeouts

The handshake timeout starts at `--timeout` (4 s) and is recalibrated from
observed handshakes: `2 × p95 + 250ms`, clamped to `[1s, --timeout]`. A trace
gets twice the handshake timeout. Addresses slower than that are not worth
recommending, and filtered ones stop wasting time.

## Finals

- **Rounds.** Every finalist gets a trace on a *fresh* connection per round.
  The latency metric is TCP connect time, which is one clean network round
  trip. It is summarized as median, p90 and jitter (mean absolute
  difference between consecutive samples, which is what a user feels
  between connections). Rounds overlapping a degraded window are discarded
  and replaced, so a hiccup never shows up as loss on every address.
- **Hold.** One keep-alive connection per finalist, pinged every
  `hold/5`, must survive the whole hold duration without being
  re-established. This targets DPI that kills long-lived flows, which is
  exactly what an XHTTP tunnel is.
- **Speed.** Only the most promising survivors (by provisional score, spread
  across /24s) are tested, strictly one at a time with canary checks
  paused, because the link is shared. Download time excludes TTFB. Upload
  time excludes one RTT measured on the warm connection. A transfer cut
  short by its time limit still yields a rate. If *every* test fails, the
  speed host is at fault, so speed is dropped from the ranking with a
  warning.
- **Origin.** With `--origin`, a warm connection per survivor fetches the
  URL several times with a cache buster. A 52x status means the edge could
  not reach the origin. If the origin check fails through every address, the
  origin is at fault and the check is ignored with a warning.

## HTTP/2 is reported, not required

The first version rejected addresses that did not negotiate HTTP/2. With
the default SNI, `speed.cloudflare.com`, every edge negotiated HTTP/1.1, so
that default rejected everything. With a user's own domain on the same
network, the same edges negotiated HTTP/2: which protocol is offered
depends on the zone behind the SNI, not only on the network. XHTTP works
over either (stream-up over HTTP/2, packet-up over HTTP/1.1), so the
protocol is recorded per round and per held connection and shown in the
results; `--require-h2` restores the strict check for setups that need it.
This is one more reason to scan with your own domain as `--sni`: it is the
only way to see the protocol your tunnel will actually get.

## Scoring

Components use saturating curves anchored at a reference value (score 0.5 at
the reference), so a score never depends on what else was in the same run
and has no cliffs. Unmeasured components are dropped and weights
renormalized. Loss is not a weighted term but a multiplier, `(1 − loss)²`,
because an address that drops connections is unusable however fast it is.
See `internal/score`.

Recommendations are picked greedily by score with at most 2 per /24 (hard)
and preferably at most 4 per /16 (relaxed only when the list would otherwise
be short).

## Testing

`internal/testutil/fakecf` provides real TLS + HTTP/2 edges on loopback,
with certificates from a throwaway CA, and a dialer that maps any address to
a scripted behaviour: latency, blackhole, reset, wrong certificate, HTTP/1
only, connection dropped after a delay, or a whole-uplink outage. The engine
tests scan such a world end to end in every mode, and cut the uplink during
the sweep and during the finals to verify that nothing is lost and no loss
leaks into the results.
