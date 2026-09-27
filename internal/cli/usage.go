package cli

const scanUsage = `Usage: cfscan scan [flags]

Discover the best Cloudflare edge addresses from this network.

Modes (-m):
  quick   sample ~1,600 /24s, short finals                   about 1-1.5 minutes
  smart   every /24, then drill into the best ones (default)  about 2-5 minutes
  full    every single address, longest finals               about 40-90 minutes

Target:
      --sni HOST          TLS SNI and Host used for every check. Use a domain you
                          serve through Cloudflare (default speed.cloudflare.com)
      --port N            port to probe (default 443)
      --origin URL        also measure end-to-end time to this https:// URL on your
                          domain, e.g. your XHTTP path (optional)
      --speed-host HOST   host serving the bandwidth test (default speed.cloudflare.com)

Address space:
      --ranges CIDRS      scan these prefixes instead of Cloudflare's list
      --ranges-file FILE  read prefixes from FILE (one per line)
      --exclude CIDRS     skip these prefixes
      --fetch-ranges      download the current list from cloudflare.com first

Scanning:
  -m, --mode MODE         quick, smart or full (default smart)
  -c, --concurrency N     maximum probes in flight (default: 128 / 192 / 384 by mode);
                          the scanner adapts below this to what the network tolerates
      --timeout D         longest handshake wait (default 4s; adapts downwards)
      --seed N            random seed, to reproduce a scan's sampling

Finals:
      --finalists N       addresses in the final evaluation
      --rounds N          measurement rounds per finalist
      --interval D        time between rounds
      --hold D            keep a connection open this long (0 disables)
      --require-h2        reject addresses that do not negotiate HTTP/2 (by default
                          HTTP/1.1 is accepted: XHTTP then uses packet-up mode)
      --allow-http1       accept HTTP/1.1 (the default; kept for compatibility)
      --max-loss F        reject finalists failing more than this fraction (default 0.2)
      --no-speed          skip bandwidth tests
      --down SIZE         download size per test, e.g. 1MB (0 disables)
      --up SIZE           upload size per test, e.g. 512KB (0 disables)
      --speed-count N     finalists to bandwidth-test (default: top + half)

Ranking and output:
  -n, --top N             addresses to recommend (default 10)
      --per-24 N          at most N recommendations per /24 (default 2, 0 = no limit)
      --per-16 N          prefer at most N per /16 (default 4, 0 = no limit)
      --prefer-colo LIST  favoured data centers (default: Germany and neighbours);
                          "none" to disable
      --weights LIST      scoring weights, e.g. latency=0.5,down=0.1
                          (latency, jitter, down, up, colo, origin)
  -f, --format F          table, ips, csv or json (default table)
  -o, --out DIR           also save best.txt, results.csv and results.json in DIR
  -v, --verbose           show rejected finalists, per-range and per-stage details
  -q, --quiet             only print results and warnings

Press Ctrl+C once to stop early and get the results measured so far.
`

const testUsage = `Usage: cfscan test [flags] [IP|CIDR ...]

Evaluate specific addresses with the full final checks: repeated rounds,
connection hold, bandwidth and (optionally) origin. Useful to re-check
yesterday's winners in seconds instead of scanning again:

  cfscan test --sni your.domain.com -i best.txt
  cfscan test --sni your.domain.com 104.16.1.7 172.64.0.0/28

Input:
  -i, --input FILE        read addresses or CIDRs from FILE ('-' for stdin)

Target:
      --sni HOST          TLS SNI and Host used for every check (default speed.cloudflare.com)
      --port N            port to probe (default 443)
      --origin URL        also measure end-to-end time to this https:// URL
      --speed-host HOST   host serving the bandwidth test (default speed.cloudflare.com)

Evaluation:
  -c, --concurrency N     maximum probes in flight (default 64)
      --timeout D         longest handshake wait (default 4s)
      --finalists N       at most this many addresses get the full evaluation (default 64)
      --rounds N          measurement rounds (default 10)
      --interval D        time between rounds (default 2s)
      --hold D            keep a connection open this long (default 20s, 0 disables)
      --require-h2        reject addresses that do not negotiate HTTP/2 (by default
                          HTTP/1.1 is accepted: XHTTP then uses packet-up mode)
      --allow-http1       accept HTTP/1.1 (the default; kept for compatibility)
      --max-loss F        reject addresses failing more than this fraction (default 0.2)
      --no-speed          skip bandwidth tests
      --down SIZE         download size per test (default 1MB)
      --up SIZE           upload size per test (default 512KB)
      --speed-count N     addresses to bandwidth-test (default: top + half)
      --seed N            random seed

Ranking and output:
  -n, --top N             addresses to recommend (default 10)
      --per-24 N          at most N recommendations per /24 (default 0 = no limit)
      --per-16 N          prefer at most N per /16 (default 0 = no limit)
      --prefer-colo LIST  favoured data centers; "none" to disable
      --weights LIST      scoring weights, e.g. latency=0.5,down=0.1
  -f, --format F          table, ips, csv or json (default table)
  -o, --out DIR           also save best.txt, results.csv and results.json in DIR
  -v, --verbose           show rejected addresses and per-stage details
  -q, --quiet             only print results and warnings
`

const rangesUsage = `Usage: cfscan ranges [flags]

Show the Cloudflare IPv4 ranges cfscan scans by default.

      --fetch   download the live list from cloudflare.com and compare it with
                the built-in snapshot
      --plain   print prefixes only, one per line
`
