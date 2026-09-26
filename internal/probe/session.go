package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// Session is a keep-alive HTTP client pinned to one edge address. It is used
// by tests that care about a connection's life rather than its birth.
type Session struct {
	p      *Prober
	host   string
	tr     *http.Transport
	client *http.Client

	mu    sync.Mutex
	dials int
	first Handshake
}

// NewSession returns a Session that connects to ip:port with SNI and Host set
// to host.
func (p *Prober) NewSession(ip netip.Addr, port int, host string) *Session {
	s := &Session{p: p, host: host}
	s.tr = p.transport(ip, port, host, true, func(h Handshake) {
		s.mu.Lock()
		if s.dials == 0 {
			s.first = h
		}
		s.dials++
		s.mu.Unlock()
	})
	s.client = &http.Client{Transport: s.tr, CheckRedirect: noRedirect}
	return s
}

// Dials returns how many connections the session has opened. For a healthy
// long-lived session it stays at 1.
func (s *Session) Dials() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dials
}

// Handshake returns the timings of the session's first connection.
func (s *Session) Handshake() Handshake {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.first
}

// Do sends a request on the session and returns the response and its TTFB.
func (s *Session) Do(ctx context.Context, method, target string, body io.Reader, size int64) (*http.Response, time.Duration, error) {
	return s.p.roundTrip(ctx, s.client, method, s.host, target, body, size)
}

// Close closes the session's connections.
func (s *Session) Close() { s.tr.CloseIdleConnections() }

// Hold is the result of a hold test.
type Hold struct {
	Proto    string        // HTTP protocol of the held connection
	Requests int           // successful requests on the connection
	Held     time.Duration // how long the connection was observed working
}

// Hold keeps one connection to ip open for d, sending a small request every
// interval, and fails if any request fails or the connection has to be
// re-established. Deep packet inspection often lets short connections through
// and kills long-lived ones, which is exactly what an XHTTP tunnel is.
// reqTimeout bounds each individual request.
func (p *Prober) Hold(ctx context.Context, ip netip.Addr, d, interval, reqTimeout time.Duration) (Hold, error) {
	if interval <= 0 {
		interval = d
	}
	s := p.NewSession(ip, p.cfg.Port, p.cfg.SNI)
	defer s.Close()

	var h Hold
	start := time.Now()
	ping := func() error {
		rctx, cancel := context.WithTimeout(ctx, reqTimeout)
		defer cancel()
		resp, _, err := s.Do(rctx, http.MethodGet, TracePath, nil, 0)
		if err != nil {
			return err
		}
		code := resp.StatusCode
		h.Proto = resp.Proto
		drain(resp)
		if code != http.StatusOK {
			return statusError(OpHold, code)
		}
		if s.Dials() > 1 {
			return NewError(OpHold, KindReset, errors.New("connection was dropped and had to be re-established"))
		}
		h.Requests++
		return nil
	}

	if err := ping(); err != nil {
		return h, wrap(OpHold, err)
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return h, wrap(OpHold, ctx.Err())
		case <-t.C:
		}
		held := time.Since(start)
		if err := ping(); err != nil {
			return h, &Error{Op: OpHold, Kind: KindOf(err), Err: fmt.Errorf("after %s: %w", held.Round(time.Second), err)}
		}
		h.Held = held
		if held >= d {
			return h, nil
		}
	}
}
