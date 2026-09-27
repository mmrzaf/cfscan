// Package probe measures a single Cloudflare edge address: whether it answers,
// whether what answers is really Cloudflare, how fast it is, and whether it
// keeps working the way an Xray XHTTP connection needs it to.
//
// Every probe dials the address directly (never through a proxy from the
// environment) and verifies the TLS certificate against the configured SNI. A
// middlebox can fake a TCP handshake, but it cannot present a valid
// certificate for your domain.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"
)

// DefaultUserAgent is sent with every HTTP request.
const DefaultUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"

// Well-known Cloudflare paths.
const (
	TracePath = "/cdn-cgi/trace"
	DownPath  = "/__down"
	UpPath    = "/__up"
)

// Dialer opens TCP connections. *net.Dialer satisfies it.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Config configures a Prober.
type Config struct {
	// Port is the TCP port to probe (default 443).
	Port int
	// SNI is the TLS server name and HTTP Host used for edge checks. Use a
	// domain you actually serve through Cloudflare for realistic results.
	SNI string
	// UserAgent overrides DefaultUserAgent.
	UserAgent string
	// RootCAs overrides the system roots (used by tests).
	RootCAs *x509.CertPool
	// Dialer overrides the default net.Dialer (used by tests).
	Dialer Dialer
}

// Prober runs probes against edge addresses. It is safe for concurrent use.
type Prober struct {
	cfg    Config
	dialer Dialer
}

// New returns a Prober for cfg.
func New(cfg Config) (*Prober, error) {
	if cfg.SNI == "" {
		return nil, errors.New("probe: SNI is required")
	}
	if cfg.Port == 0 {
		cfg.Port = 443
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, fmt.Errorf("probe: invalid port %d", cfg.Port)
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = DefaultUserAgent
	}
	d := cfg.Dialer
	if d == nil {
		d = &net.Dialer{}
	}
	return &Prober{cfg: cfg, dialer: d}, nil
}

// SNI returns the configured server name.
func (p *Prober) SNI() string { return p.cfg.SNI }

// Port returns the configured port.
func (p *Prober) Port() int { return p.cfg.Port }

// Handshake holds the timings of establishing one TLS connection.
type Handshake struct {
	// Connect is the TCP handshake time, i.e. one network round trip.
	Connect time.Duration
	// TLS is the TLS handshake time.
	TLS time.Duration
	// ALPN is the negotiated application protocol ("h2" or "http/1.1").
	ALPN string
	// Version is the negotiated TLS version.
	Version string
}

// Total returns Connect + TLS.
func (h Handshake) Total() time.Duration { return h.Connect + h.TLS }

// Handshake opens a TCP connection to ip, completes a TLS handshake with the
// configured SNI (verifying the certificate), and closes it.
func (p *Prober) Handshake(ctx context.Context, ip netip.Addr) (Handshake, error) {
	c, hs, err := p.dialTLS(ctx, ip, p.cfg.Port, p.cfg.SNI)
	if err != nil {
		return hs, err
	}
	_ = c.Close()
	return hs, nil
}

func (p *Prober) tlsConfig(sni string) *tls.Config {
	return &tls.Config{
		ServerName: sni,
		RootCAs:    p.cfg.RootCAs,
		NextProtos: []string{"h2", "http/1.1"},
		MinVersion: tls.VersionTLS12,
	}
}

func (p *Prober) dialTLS(ctx context.Context, ip netip.Addr, port int, sni string) (*tls.Conn, Handshake, error) {
	var hs Handshake
	addr := netip.AddrPortFrom(ip, uint16(port)).String()

	t0 := time.Now()
	raw, err := p.dialer.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return nil, hs, wrap(OpConnect, err)
	}
	hs.Connect = time.Since(t0)

	conn := tls.Client(raw, p.tlsConfig(sni))
	t1 := time.Now()
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, hs, wrap(OpTLS, err)
	}
	hs.TLS = time.Since(t1)

	st := conn.ConnectionState()
	hs.ALPN = st.NegotiatedProtocol
	hs.Version = tls.VersionName(st.Version)
	return conn, hs, nil
}

// transport returns an HTTP transport whose every connection goes to ip,
// whatever the request URL says. onDial observes each new connection.
func (p *Prober) transport(ip netip.Addr, port int, sni string, keepAlive bool, onDial func(Handshake)) *http.Transport {
	return &http.Transport{
		Proxy: nil, // never route probes through HTTP_PROXY and friends
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, hs, err := p.dialTLS(ctx, ip, port, sni)
			if err != nil {
				return nil, err
			}
			if onDial != nil {
				onDial(hs)
			}
			return c, nil
		},
		ForceAttemptHTTP2:      true,
		DisableKeepAlives:      !keepAlive,
		DisableCompression:     true,
		MaxIdleConnsPerHost:    1,
		MaxConnsPerHost:        1,
		IdleConnTimeout:        5 * time.Minute,
		MaxResponseHeaderBytes: 64 << 10,
	}
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// roundTrip sends one request and returns the response and its time to first
// byte.
func (p *Prober) roundTrip(ctx context.Context, c *http.Client, method, host, target string, body io.Reader, size int64) (*http.Response, time.Duration, error) {
	// TTFB runs from getting a (dialed or reused) connection to the first
	// response byte. GotConn is always reported before the request is
	// written; WroteHeaders is not a safe anchor, because with HTTP/2 it can
	// be reported after the response has already started arriving.
	var got, first atomic.Int64
	trace := &httptrace.ClientTrace{
		GotConn:              func(httptrace.GotConnInfo) { got.Store(time.Now().UnixNano()) },
		GotFirstResponseByte: func() { first.Store(time.Now().UnixNano()) },
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), method, "https://"+host+target, body)
	if err != nil {
		return nil, 0, wrap(OpHTTP, err)
	}
	req.Host = host
	req.Header.Set("User-Agent", p.cfg.UserAgent)
	req.Header.Set("Cache-Control", "no-cache")
	if body != nil {
		req.ContentLength = size
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, 0, wrap(OpHTTP, err)
	}
	var ttfb time.Duration
	if g, f := got.Load(), first.Load(); g > 0 && f > g {
		ttfb = time.Duration(f - g)
	}
	return resp, ttfb, nil
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
}

func statusError(op Op, code int) error {
	return Errorf(op, KindHTTP, "unexpected status %d %s", code, http.StatusText(code))
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
