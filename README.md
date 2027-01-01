# cfscan

Find the fastest, cleanest Cloudflare IPv4 edge addresses from the network you
are on, so you can use them in Xray (XHTTP), V2Ray and similar tools instead of
whatever address DNS hands out.

On heavily filtered networks, Cloudflare addresses are not equal. Some prefixes
are blocked or throttled, and some let a handshake through and then kill the
connection. Some are routed to a data center on the other side of the world.
Which ones work changes with the ISP and the time of day. `cfscan` measures
all of this and gives you a short, diverse list of addresses that actually
work, now, from where you are.

- **Smart funnel.** It sweeps every /24 first, spends effort only where the
  sweep found signal, then drills into the best /24s address by address.
- **It verifies Cloudflare is really answering.** Every check completes TLS
  with your SNI and verifies the certificate, then fetches `/cdn-cgi/trace`.
  A middlebox can fake a TCP handshake; it cannot fake a valid certificate
  for your domain.
- **It knows when your network is the problem.** Canary addresses are
  re-probed throughout the scan. When the uplink stalls or throttles, the
  scanner pauses and backs off, then re-tests everything that failed in the
  meantime, instead of blacklisting good addresses.
- **It tests what XHTTP needs.** Every finalist must hold a long-lived
  connection, which DPI often kills while letting short ones through, and
  the negotiated protocol (HTTP/2 or HTTP/1.1) is reported for each address.
  Finalists are also measured over repeated rounds for latency, jitter and
  loss, get download and upload tests, and can optionally get an end-to-end
  check through to your origin.
- **It gives you a diverse list.** At most 2 addresses per /24, spread across
  /16s, so one filtered prefix cannot take out all your fallbacks.
- **Standard library only.** No dependencies, one static binary.

```
cfscan smart · 6m48s · seed 8211930496734107
network 5.120.33.4 (IR) · SNI cdn.example.com · probe timeout 1.3s

 #  IP              COLO   RTT   P90  JITTER  LOSS  DOWN    UP  SCORE
 1  104.18.39.21    FRA   71ms  78ms   3.1ms    0%  24.6   6.2   68.8
 2  172.67.180.9    FRA   74ms  83ms   4.0ms    0%  22.1   7.0   67.9
 3  104.17.211.140  AMS   69ms  80ms   5.2ms    0%  19.8   5.1   62.4
 ...

RTT = TCP connect time (one network round trip) · DOWN/UP in Mbit/s

funnel  bootstrap 192→121 · sweep 5956→1840 · rescue 412→97 · confirm 2000→1702 · deep 10160→8233 · verify 238→231 · finals 30→21
best    104.18.39.21,172.67.180.9,104.17.211.140,...
```

*(Illustrative output. Your numbers depend on your network.)*

## Install

You need Go 1.27 or newer. Prebuilt binaries for Linux, macOS and Windows
are attached to each [release](https://github.com/mmrzaf/cfscan/releases).

```sh
git clone <this repo> cfscan && cd cfscan
make build            # -> bin/cfscan
# or: go build -o cfscan ./cmd/cfscan
```

`make release` cross-compiles static binaries for Linux (amd64, arm64, armv7,
386), macOS and Windows into `dist/`.

## Quick start

```sh
# Recommended: a smart scan with your own Cloudflare-proxied domain as SNI.
cfscan scan --sni cdn.example.com -o results

# A minute-long scan, e.g. after switching networks.
cfscan scan -m quick --sni cdn.example.com

# Re-check yesterday's winners in seconds instead of scanning again.
cfscan test --sni cdn.example.com -i results/best.txt

# Also measure the full path to your origin (use your XHTTP path).
cfscan scan --sni cdn.example.com --origin https://cdn.example.com/your-xhttp-path
```

**Turn off your VPN or proxy before scanning.** Otherwise you measure its
network, not yours. `cfscan` warns you if Cloudflare sees you outside Iran.

Press **Ctrl+C** once to stop early and still get a ranked list of what has
been measured. Press it twice to quit immediately.

## Modes

| Mode    | What it does                                                        | Typical time |
|---------|---------------------------------------------------------------------|--------------|
| `quick` | Samples ~1,200 /24s spread over every /16, adds 400 more from the best /16s, rescues near-misses, checks 32 addresses in each of the 12 best /24s. Finals: 16 addresses × 5 rounds, 8s hold. | 1–1.5 minutes |
| `smart` | Sweeps all 5,956 /24s, rescues near-misses, confirms the 500 fastest, then scans every address of the 40 best /24s. Finals: 30 addresses × 10 rounds, 20s hold. *(default)* | 2–5 minutes |
| `full`  | Probes all ~1.5 million addresses, then verifies the 1,500 fastest. Finals: 40 addresses × 15 rounds, 30s hold. | 40–90 minutes |
| `test`  | (`cfscan test`) Runs the finals on addresses you supply.             | seconds |

Times depend mostly on how much of the space is filtered on your network,
because filtered addresses cost a full timeout. (Measured on an Iranian
mobile network where ~60% of the space was filtered: quick 1m15s, smart 2m16s.)

## How it works

```
                        ┌──────────────────────────────────────────────┐
 bootstrap              │ ~200 addresses spread over every /16         │
                        │ → canaries, timeout calibration, who am I    │
                        └──────────────────────────────────────────────┘
                                          │
 sweep      5,956 /24s × 1 address        TCP + TLS (cert verified)
 rescue     failed /24s in mostly-working /16s get a second chance
 confirm    500 fastest /24s × 4 more     + /cdn-cgi/trace, protocol, colo
 deep       40 best /24s × every address  (≤3 per /16, interleaved)
 verify     6 fastest per deep /24        + trace
                                          │
 finals     30 addresses                  10 trace rounds → latency, p90, jitter, loss
                                          20s connection hold
                                          download + upload (best ~15, one at a time)
                                          origin TTFB (optional)
                                          → score → diverse top 10
```

**Why /24s first.** Cloudflare announces its space in big prefixes, and ISPs
route and filter at prefix granularity, so the addresses in one /24 almost
always behave alike. One probe per /24 covers the whole space in a few
thousand probes. The expensive work then goes only to /24s that showed
signal. The deep stage still checks every address in the best /24s, because
filtering sometimes does hit single addresses. It catches the one bad address
in a good /24, and finds the best address inside it.

**Checks get stricter as the pool shrinks.** The sweep only needs a TCP+TLS
handshake. From the confirm stage on, every check is a real HTTP request to
`/cdn-cgi/trace` on a fresh connection. It proves the edge serves your SNI,
tells which data center (colo) answered, and which HTTP version was
negotiated. XHTTP prefers HTTP/2 (stream-up mode) but also works over
HTTP/1.1 (packet-up mode). Which one you get depends on the domain behind
the SNI (`speed.cloudflare.com` only offers HTTP/1.1; a normal zone offers
HTTP/2) and sometimes on the network, so the
protocol is shown in the PROTO column rather than required. Use
`--require-h2` to reject HTTP/1.1 addresses.

**Network health (canaries).** A few known-good addresses, one per /16, are
re-probed every 2 seconds. If most fail, or latency jumps well above the
baseline, the uplink is in trouble. Scanning pauses, concurrency is halved,
and every probe that failed during that period is re-tested once the network
is back. Failures are only final after the monitor has had the chance to
notice a problem that overlapped them. A plain error rate cannot tell "my
network hiccupped" from "this range is blocked", because most of the space
fails anyway. If the canaries fail but spare canaries work, the canaries
themselves got blocked, and they are replaced.

**Adaptive concurrency.** Too many connection attempts at once fill a
mobile link's queues, inflate every measurement and can get the scan
flagged. The scanner measures the canaries' handshake time *quietly* at the
start (the baseline). When the canaries later answer at more than twice
that, the link is congested and concurrency is cut by a quarter. When they
fail, it is halved. Otherwise it grows, fast at first, then one slot at a
time near the level where trouble last began (AIMD with a remembered
ceiling, like TCP). The report shows where it settled: on a university
network it stays near the ceiling, while a mobile network settles far lower.
Local socket exhaustion also backs off instead of blaming the address. The handshake timeout adapts too, to about twice the
95th-percentile handshake time. That makes later stages fast without cutting
off slow addresses that do work.

**Finals.** Each finalist is measured over repeated rounds on fresh
connections. A round disturbed by a network hiccup is thrown away and
replaced. Addresses losing more than 20% of rounds are rejected. Survivors
must then keep one connection alive and working for the hold
duration. The most promising survivors get bandwidth tests one at a time, so
they do not compete for the link. With `--origin`, every survivor also
fetches a URL on your domain (with a cache buster) to measure the true
end-to-end time.

**Scoring.** Each measurement maps to 0–1 with a smooth curve:

| Component | Curve                          | Default weight |
|-----------|--------------------------------|----------------|
| latency   | 100ms / (100ms + 0.7·median + 0.3·p90) | 0.35 |
| jitter    | 20ms / (20ms + jitter)         | 0.15 |
| download  | Mbps / (Mbps + 10)             | 0.15 |
| upload    | Mbps / (Mbps + 5)              | 0.10 |
| colo      | 1 preferred · 0.5 other · 0.3 unknown | 0.10 |
| origin    | 250ms / (250ms + TTFB)         | 0.15 (only with `--origin`) |

The weighted average (over the components that were measured) is multiplied
by `(1 − loss)²` and scaled to 0–100. The list of recommended addresses is
then picked from the top down: at most `--per-24` (2) per /24, and preferably
at most `--per-16` (4) per /16.

Preferred colos default to Germany (FRA, DUS, HAM, MUC, BER, STR) and nearby
European ones, because that is where the origin behind this tool lives.
Change them with `--prefer-colo`, or disable them with `--prefer-colo none`.
`--origin` measures the real path and makes the colo guess mostly
unnecessary.

## Using the results with Xray

Put one of the addresses where your client connects, and keep your own
domain as the TLS server name and HTTP host. For example, in an Xray outbound:
`"address": "104.18.39.21"`, with `"serverName": "cdn.example.com"` in
`tlsSettings` and `"host": "cdn.example.com"` in `xhttpSettings`. Keep a couple
of the other addresses as fallbacks. They are chosen from different /24s for
exactly that reason. Scan with `--sni` set to that same domain, so the results
reflect how your domain is filtered.

## Output

The table goes to stdout and progress goes to stderr, so
`cfscan scan -f ips > best.txt` works.

| `-f` / `--format` | Content                                           |
|-------------------|---------------------------------------------------|
| `table` (default) | recommendations, funnel, warnings; `-v` adds rejected finalists with reasons, per-range statistics and per-stage failure breakdowns |
| `ips`             | recommended addresses, one per line              |
| `csv`             | every finalist with all metrics                   |
| `json`            | everything, including stages, ranges and canaries |

`-o DIR` also writes `best.txt`, `results.csv` and `results.json` into `DIR`.
The tool keeps no state of its own. To reuse results, feed `best.txt` back to
`cfscan test -i`.

## Tips

- **Use your own domain as `--sni`.** Filtering is often SNI-based, so an
  address that is clean for `speed.cloudflare.com` may not be clean for your
  domain, and the other way round.
- **Scan per network and per time of day.** Results on mobile data at night
  can differ completely from home broadband in the morning. `-o results-mci`,
  `-o results-home` and so on keep them apart.
- **Re-test before re-scanning.** `cfscan test -i best.txt` takes seconds and
  tells you whether yesterday's list still holds.
- **Go easy on mobile networks.** If a scan causes trouble, lower `-c`
  (e.g. `-c 64`). The scanner backs off on its own, but a lower ceiling is
  gentler.
- **Look at `-v`.** Failure kinds tell you a lot. Mostly `timeout` means
  filtering by address, `reset` or `tls` means DPI interference, and `cert`
  means something other than Cloudflare answered.

## Command reference

```
cfscan scan   [flags]               discover and rank addresses
cfscan test   [flags] [IP|CIDR...]  evaluate specific addresses
cfscan ranges [--fetch] [--plain]   show the Cloudflare ranges in use
cfscan version
```

Run `cfscan scan -h` and `cfscan test -h` for all flags. The commonly used ones:

| Flag | Meaning |
|------|---------|
| `--sni HOST` | TLS SNI and Host for every check (default `speed.cloudflare.com`) |
| `-m, --mode` | `quick`, `smart` (default) or `full` |
| `--origin URL` | also measure end-to-end time to an `https://` URL on your domain |
| `-n, --top N` | how many addresses to recommend (default 10) |
| `-c, --concurrency N` | ceiling for in-flight probes |
| `--ranges`, `--exclude`, `--fetch-ranges` | control the address space |
| `--no-speed`, `--down`, `--up` | bandwidth tests |
| `--hold D`, `--rounds N`, `--require-h2` | finals |
| `--prefer-colo`, `--weights`, `--per-24`, `--per-16` | ranking |
| `-f`, `-o`, `-v`, `-q` | output |

Cloudflare's list is built in (see `cfscan ranges`). `--fetch-ranges` uses
the live list from cloudflare.com, and `cfscan ranges --fetch` shows whether
the built-in copy is out of date.

Exit status: 0 on success; 1 when the scan failed or nothing passed; 2 on
invalid usage; 130 when interrupted (partial results are still printed).

## Limitations

- **TLS fingerprint.** Probes use Go's TLS stack. Xray usually imitates a
  browser with uTLS, and DPI that keys on fingerprints could treat the two
  differently. Mimicking a browser would need a third-party library, which
  this project deliberately avoids. In practice, address-level filtering
  dominates, and `cfscan test` against your live setup settles any doubt.
- **Bandwidth** is measured against `speed.cloudflare.com` through each
  address (override with `--speed-host`). If that host is blocked on your
  network, the tool says so and ranks without speed.
- **IPv4 only**, by design.
- **Results are a snapshot.** Filtering changes. Re-test often. It is cheap.

## Development

```
cmd/cfscan/          entry point
internal/cli         commands, flags, signal handling
internal/config      settings and mode presets
internal/ranges      Cloudflare list, CIDR → /24 block space
internal/probe       handshake, trace, hold, speed and origin probes
internal/throttle    resizable limiter and AIMD controller
internal/canary      network health monitor
internal/engine      bootstrap, discovery funnel, finals, results
internal/score       scoring and diversity-aware picking
internal/stats       median, percentiles, jitter
internal/progress    live terminal status
internal/report      table, CSV, JSON output
internal/sysx        open-file limit
internal/testutil/fakecf  fake Cloudflare edges and a scriptable network
```

`make check` runs gofmt, vet and the tests. `make race` runs the tests under
the race detector. The engine tests scan a small fake Internet with good,
slow, filtered, DPI-reset, wrong-certificate, HTTP/1-only and
connection-dropping ranges, served by real TLS/HTTP-2 servers on loopback.
They also cut the "uplink" mid-sweep and mid-finals to check that nothing is
lost. See [docs/DESIGN.md](docs/DESIGN.md) for the reasoning behind the
design.
