package probe

import (
	"context"
	"io"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"
)

// Speed is one throughput measurement.
type Speed struct {
	Bytes    int64
	Duration time.Duration
	// Partial is set when the transfer was cut short by its time limit; the
	// rate is still meaningful, it was just measured over fewer bytes.
	Partial bool
}

// Mbps returns the rate in megabits per second.
func (s Speed) Mbps() float64 {
	if s.Bytes <= 0 || s.Duration <= 0 {
		return 0
	}
	return float64(s.Bytes) * 8 / s.Duration.Seconds() / 1e6
}

// SpeedResult holds download and upload measurements through one address.
type SpeedResult struct {
	Down    Speed
	DownErr error
	Up      Speed
	UpErr   error
	// RTT is the request round trip measured on the warm connection.
	RTT time.Duration
}

// Speed measures download and upload throughput through ip using
// speed.cloudflare.com-style endpoints on host. Both directions share one warm
// connection so the handshake is not counted. Each direction is limited to
// timeout; a transfer cut short still yields a (partial) rate.
func (p *Prober) Speed(ctx context.Context, ip netip.Addr, host string, down, up int64, timeout time.Duration) SpeedResult {
	var r SpeedResult
	s := p.NewSession(ip, p.cfg.Port, host)
	defer s.Close()

	wctx, cancel := context.WithTimeout(ctx, timeout)
	resp, ttfb, err := s.Do(wctx, http.MethodGet, TracePath, nil, 0)
	cancel()
	if err == nil {
		code := resp.StatusCode
		drain(resp)
		if code != http.StatusOK {
			err = statusError(OpHTTP, code)
		}
	}
	if err != nil {
		r.DownErr, r.UpErr = err, err
		return r
	}
	r.RTT = ttfb

	if down > 0 {
		r.Down, r.DownErr = s.download(ctx, down, timeout)
	}
	if up > 0 {
		r.Up, r.UpErr = s.upload(ctx, up, timeout, r.RTT)
	}
	return r
}

func (s *Session) download(ctx context.Context, n int64, timeout time.Duration) (Speed, error) {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, _, err := s.Do(dctx, http.MethodGet, DownPath+"?bytes="+itoa(n), nil, 0)
	if err != nil {
		return Speed{}, wrap(OpDownload, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Speed{}, statusError(OpDownload, resp.StatusCode)
	}
	start := time.Now()
	got, err := io.Copy(io.Discard, io.LimitReader(resp.Body, n))
	sp := Speed{Bytes: got, Duration: max(time.Since(start), time.Millisecond)}
	if err != nil {
		if got > 0 && dctx.Err() != nil && ctx.Err() == nil {
			sp.Partial = true
			return sp, nil
		}
		return sp, wrap(OpDownload, err)
	}
	sp.Partial = got < n
	return sp, nil
}

func (s *Session) upload(ctx context.Context, n int64, timeout, rtt time.Duration) (Speed, error) {
	uctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	body := &patternReader{remain: n}
	start := time.Now()
	resp, _, err := s.Do(uctx, http.MethodPost, UpPath, body, n)
	elapsed := time.Since(start)
	sent := body.sent.Load()
	if err != nil {
		if sent > 0 && uctx.Err() != nil && ctx.Err() == nil {
			return Speed{Bytes: sent, Duration: elapsed, Partial: true}, nil
		}
		return Speed{}, wrap(OpUpload, err)
	}
	code := resp.StatusCode
	drain(resp)
	if code != http.StatusOK {
		return Speed{}, statusError(OpUpload, code)
	}
	// The response arrives one round trip after the last byte left.
	d := elapsed - rtt
	if d < elapsed/2 {
		d = elapsed / 2
	}
	return Speed{Bytes: n, Duration: max(d, time.Millisecond)}, nil
}

// uploadChunk is incompressible filler for upload tests.
var uploadChunk = func() []byte {
	b := make([]byte, 32<<10)
	r := rand.New(rand.NewPCG(0x5eed, 0xcf5ca11))
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}()

type patternReader struct {
	remain int64
	off    int
	sent   atomic.Int64
}

func (r *patternReader) Read(p []byte) (int, error) {
	if r.remain <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remain {
		p = p[:r.remain]
	}
	n := 0
	for n < len(p) {
		c := copy(p[n:], uploadChunk[r.off:])
		n += c
		r.off = (r.off + c) % len(uploadChunk)
	}
	r.remain -= int64(n)
	r.sent.Add(int64(n))
	return n, nil
}
