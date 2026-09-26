package probe

import (
	"context"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"
)

// Origin is the result of an end-to-end check through the edge to your
// origin server.
type Origin struct {
	Status int
	Proto  string
	// TTFB holds one time-to-first-byte per request on the warm connection:
	// client→edge round trip + edge→origin round trip + origin time.
	TTFB []time.Duration
}

// Origin requests target through ip n times on one connection (after a
// warm-up request that absorbs the handshake). A cache-busting query parameter
// makes sure every request reaches the origin. Any status below 500 counts as
// success: the point is that the path works, not what the page says.
func (p *Prober) Origin(ctx context.Context, ip netip.Addr, target *url.URL, n int, timeout time.Duration) (Origin, error) {
	var o Origin
	port := 443
	if ps := target.Port(); ps != "" {
		v, err := strconv.Atoi(ps)
		if err != nil {
			return o, Errorf(OpOrigin, KindOther, "invalid port in %s", target)
		}
		port = v
	}
	s := p.NewSession(ip, port, target.Hostname())
	defer s.Close()

	path := target.EscapedPath()
	if path == "" {
		path = "/"
	}
	q := target.Query()
	for i := 0; i <= n; i++ {
		q.Set("_cfscan", strconv.FormatUint(rand.Uint64(), 36))
		rctx, cancel := context.WithTimeout(ctx, timeout)
		resp, ttfb, err := s.Do(rctx, http.MethodGet, path+"?"+q.Encode(), nil, 0)
		if err != nil {
			cancel()
			return o, wrap(OpOrigin, err)
		}
		o.Status, o.Proto = resp.StatusCode, resp.Proto
		drain(resp)
		cancel()
		if o.Status >= 500 {
			return o, originStatusError(o.Status)
		}
		if i > 0 { // request 0 warms the connection up
			o.TTFB = append(o.TTFB, ttfb)
		}
	}
	return o, nil
}

func originStatusError(code int) error {
	if code >= 520 && code <= 530 {
		return Errorf(OpOrigin, KindHTTP, "Cloudflare could not reach the origin (status %d)", code)
	}
	return Errorf(OpOrigin, KindHTTP, "origin returned status %d", code)
}
