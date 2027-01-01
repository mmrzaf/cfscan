package probe

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Trace is the result of fetching /cdn-cgi/trace through one edge address on
// a fresh connection. A valid trace proves the address is a working
// Cloudflare edge for the configured SNI, and tells which data center (colo)
// served it.
type Trace struct {
	Handshake
	// TTFB is the time from sending the request to the first response byte on
	// the established connection: one round trip plus edge processing.
	TTFB time.Duration
	// Proto is the HTTP protocol used, e.g. "HTTP/2.0".
	Proto string

	Colo     string // IATA code of the serving data center, e.g. "FRA"
	Loc      string // country of the client as seen by Cloudflare
	ClientIP string // public address of the client as seen by Cloudflare
	Host     string // Host the edge saw
	TLSInfo  string // TLS version the edge saw
	HTTPInfo string // HTTP version the edge saw
	Warp     string
}

// Trace fetches /cdn-cgi/trace from ip on a new connection.
func (p *Prober) Trace(ctx context.Context, ip netip.Addr) (Trace, error) {
	var hs Handshake
	tr := p.transport(ip, p.cfg.Port, p.cfg.SNI, false, func(h Handshake) { hs = h })
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, CheckRedirect: noRedirect}

	resp, ttfb, err := p.roundTrip(ctx, c, http.MethodGet, p.cfg.SNI, TracePath, nil, 0)
	if err != nil {
		return Trace{Handshake: hs}, wrap(OpTrace, err)
	}
	defer resp.Body.Close()
	t, err := readTrace(resp)
	t.Handshake, t.TTFB = hs, ttfb
	return t, err
}

func readTrace(resp *http.Response) (Trace, error) {
	defer drain(resp)
	t := Trace{Proto: resp.Proto}
	if resp.StatusCode != http.StatusOK {
		return t, statusError(OpTrace, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	if err != nil {
		return t, wrap(OpTrace, err)
	}
	parseTrace(body, &t)
	if t.Colo == "" {
		return t, Errorf(OpTrace, KindProtocol, "response is not a Cloudflare trace")
	}
	return t, nil
}

func parseTrace(body []byte, t *Trace) {
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "colo":
			t.Colo = strings.ToUpper(v)
		case "loc":
			t.Loc = strings.ToUpper(v)
		case "ip":
			t.ClientIP = v
		case "h":
			t.Host = v
		case "tls":
			t.TLSInfo = v
		case "http":
			t.HTTPInfo = v
		case "warp":
			t.Warp = v
		}
	}
}
