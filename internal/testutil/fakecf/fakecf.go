// Package fakecf is a test double for the Cloudflare edge and for the network
// between the scanner and it. Edges are real TLS/HTTP-2 servers on loopback
// that speak the endpoints cfscan uses; Network is a dialer that routes each
// "Cloudflare address" to an edge with scripted latency and failures.
//
// It is only imported by tests.
package fakecf

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Host names the fake edges hold certificates for.
const (
	EdgeHost   = "edge.test"
	SpeedHost  = "speed.test"
	OriginHost = "origin.test"
)

// CA issues certificates for fake edges.
type CA struct {
	Pool *x509.CertPool
	good tls.Certificate
	bad  tls.Certificate
}

// NewCA creates a CA, a certificate valid for the fake host names, and one
// for an unrelated name (to simulate a middlebox answering TLS).
func NewCA(t testing.TB) *CA {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fakecf root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	leaf := func(serial int64, names ...string) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: names[0]},
			DNSNames:     names,
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	return &CA{
		Pool: pool,
		good: leaf(2, EdgeHost, SpeedHost, OriginHost),
		bad:  leaf(3, "middlebox.test"),
	}
}

// Edge is a fake Cloudflare data center.
type Edge struct {
	Colo     string
	Loc      string
	ClientIP string
	// DownRate caps download throughput in bytes per second (0 = unlimited).
	DownRate int64
	// OriginDelay is added to requests for any non-Cloudflare path.
	OriginDelay time.Duration
	// OriginStatus is returned for non-Cloudflare paths (default 200).
	OriginStatus int

	srv      *httptest.Server
	Requests atomic.Int64
}

// EdgeOption configures an Edge.
type EdgeOption func(*edgeOpts)

type edgeOpts struct {
	http1   bool
	badCert bool
}

// HTTP1Only makes the edge refuse HTTP/2.
func HTTP1Only() EdgeOption { return func(o *edgeOpts) { o.http1 = true } }

// BadCert makes the edge present a certificate for an unrelated name.
func BadCert() EdgeOption { return func(o *edgeOpts) { o.badCert = true } }

// NewEdge starts an edge for colo. It is shut down when the test ends.
func NewEdge(t testing.TB, ca *CA, colo string, opts ...EdgeOption) *Edge {
	t.Helper()
	var o edgeOpts
	for _, f := range opts {
		f(&o)
	}
	e := &Edge{Colo: colo, Loc: "IR", ClientIP: "5.160.0.1", OriginStatus: http.StatusOK}
	mux := http.NewServeMux()
	mux.HandleFunc("/cdn-cgi/trace", e.trace)
	mux.HandleFunc("/__down", e.down)
	mux.HandleFunc("/__up", e.up)
	mux.HandleFunc("/", e.origin)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.Requests.Add(1)
		mux.ServeHTTP(w, r)
	}))
	srv.EnableHTTP2 = !o.http1
	cert := ca.good
	if o.badCert {
		cert = ca.bad
	}
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.Config.ErrorLog = discardLogger()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	e.srv = srv
	return e
}

// Addr returns the edge's listening address.
func (e *Edge) Addr() string { return e.srv.Listener.Addr().String() }

func (e *Edge) trace(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintf(w, "fl=1f1\nh=%s\nip=%s\nts=%d.000\nvisit_scheme=https\nuag=%s\ncolo=%s\nsliver=none\nhttp=%s\nloc=%s\ntls=TLSv1.3\nsni=plaintext\nwarp=off\ngateway=off\nrbi=off\nkex=X25519\n",
		r.Host, e.ClientIP, time.Now().Unix(), r.UserAgent(), e.Colo, protoName(r), e.Loc)
}

func protoName(r *http.Request) string {
	if r.ProtoMajor == 2 {
		return "http/2"
	}
	return "http/1.1"
}

func (e *Edge) down(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
	if err != nil || n < 0 {
		http.Error(w, "bad bytes", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	buf := make([]byte, 16<<10)
	start := time.Now()
	var sent int64
	for sent < n {
		c := min(int64(len(buf)), n-sent)
		if _, err := w.Write(buf[:c]); err != nil {
			return
		}
		sent += c
		if e.DownRate > 0 {
			want := time.Duration(float64(sent) / float64(e.DownRate) * float64(time.Second))
			if d := want - time.Since(start); d > 0 {
				select {
				case <-time.After(d):
				case <-r.Context().Done():
					return
				}
			}
		}
	}
}

func (e *Edge) up(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	_, _ = io.Copy(io.Discard, r.Body)
	w.WriteHeader(http.StatusOK)
}

func (e *Edge) origin(w http.ResponseWriter, r *http.Request) {
	if e.OriginDelay > 0 {
		select {
		case <-time.After(e.OriginDelay):
		case <-r.Context().Done():
			return
		}
	}
	w.WriteHeader(e.OriginStatus)
	_, _ = io.WriteString(w, "origin\n")
}

// Behavior scripts how the network treats one address.
type Behavior struct {
	// Edge receives the connection. A nil Edge refuses connections.
	Edge *Edge
	// Latency delays connection establishment, like a network round trip.
	Latency time.Duration
	// Blackhole drops everything: dials hang until their deadline.
	Blackhole bool
	// Reset accepts TCP and immediately closes it, as DPI middleboxes do.
	Reset bool
	// DropAfter closes established connections after this long.
	DropAfter time.Duration
}

// Network routes dials by destination address.
type Network struct {
	mu     sync.RWMutex
	route  func(netip.Addr) Behavior
	outage atomic.Bool
	// Dials counts every dial attempt.
	Dials atomic.Int64

	inflight atomic.Int64
	capacity atomic.Int64 // 0 = unlimited
	perExtra atomic.Int64 // ns of added latency per dial beyond capacity
}

// SetCongestion models a bufferbloated uplink: every dial in flight beyond
// capacity adds perExtra latency to each new dial, like a mobile link whose
// queues fill up when too many connections are opened at once.
func (n *Network) SetCongestion(capacity int, perExtra time.Duration) {
	n.capacity.Store(int64(capacity))
	n.perExtra.Store(int64(perExtra))
}

// Inflight returns the number of dials in progress.
func (n *Network) Inflight() int { return int(n.inflight.Load()) }

// NewNetwork returns a Network that asks route how to treat each address.
func NewNetwork(route func(netip.Addr) Behavior) *Network {
	return &Network{route: route}
}

// SetRoute replaces the routing function.
func (n *Network) SetRoute(route func(netip.Addr) Behavior) {
	n.mu.Lock()
	n.route = route
	n.mu.Unlock()
}

// SetOutage simulates the whole uplink going dark (true) or coming back.
func (n *Network) SetOutage(down bool) { n.outage.Store(down) }

// DialContext implements probe.Dialer.
func (n *Network) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	n.Dials.Add(1)
	cur := n.inflight.Add(1)
	defer n.inflight.Add(-1)
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	n.mu.RLock()
	b := n.route(ap.Addr())
	n.mu.RUnlock()

	if n.outage.Load() || b.Blackhole {
		<-ctx.Done()
		return nil, &net.OpError{Op: "dial", Net: network, Err: ctx.Err()}
	}
	if c := n.capacity.Load(); c > 0 && cur > c {
		b.Latency += time.Duration(cur-c) * time.Duration(n.perExtra.Load())
	}
	if b.Latency > 0 {
		t := time.NewTimer(b.Latency)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return nil, &net.OpError{Op: "dial", Net: network, Err: ctx.Err()}
		}
	}
	if b.Edge == nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	}
	if b.Reset {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", b.Edge.Addr())
	if err != nil {
		return nil, err
	}
	if b.DropAfter > 0 {
		time.AfterFunc(b.DropAfter, func() { _ = c.Close() })
	}
	return c, nil
}
