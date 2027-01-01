# Changelog

## 0.1.0

First release.

* Smart funnel scan: sweeps every Cloudflare /24, drills into prefixes with
  signal, and verifies each finalist with a real TLS handshake, certificate
  check and `/cdn-cgi/trace` lookup.
* Network health monitoring with canary probes, latency-based congestion
  control and a quiet baseline; addresses are not blamed for a problem on your
  own link, and failures are retested once the network settles.
* Finalists are checked for long-lived connection stability (XHTTP), repeated
  for latency, jitter and loss, speed-tested, and optionally verified end to
  end against your origin. The negotiated protocol (HTTP/2 or HTTP/1.1) is
  reported.
* Diverse ranking with per-/24 and per-/16 limits, configurable weights and
  colo preference.
* Commands: `scan` (`quick`, `smart`, `full`), `test`, `ranges` and `version`;
  table, address list, CSV and JSON output; live progress and plain logs.
* Standard library only: one static binary for Linux, macOS and Windows.
