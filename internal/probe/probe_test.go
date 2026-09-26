package probe_test

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"cfscan/internal/probe"
	"cfscan/internal/testutil/fakecf"
)

var (
	ipGood    = netip.MustParseAddr("104.16.0.1")
	ipRefused = netip.MustParseAddr("104.16.0.2")
	ipBlack   = netip.MustParseAddr("104.16.0.3")
	ipReset   = netip.MustParseAddr("104.16.0.4")
	ipBadCert = netip.MustParseAddr("104.16.0.5")
	ipHTTP1   = netip.MustParseAddr("104.16.0.6")
	ipDrop    = netip.MustParseAddr("104.16.0.7")
	ipSlow    = netip.MustParseAddr("104.16.0.8")
)

type env struct {
	ca     *fakecf.CA
	fra    *fakecf.Edge
	net    *fakecf.Network
	prober *probe.Prober
}

func setup(t *testing.T) *env {
	t.Helper()
	ca := fakecf.NewCA(t)
	fra := fakecf.NewEdge(t, ca, "FRA")
	bad := fakecf.NewEdge(t, ca, "EVL", fakecf.BadCert())
	h1 := fakecf.NewEdge(t, ca, "AMS", fakecf.HTTP1Only())
	n := fakecf.NewNetwork(func(ip netip.Addr) fakecf.Behavior {
		switch ip {
		case ipGood:
			return fakecf.Behavior{Edge: fra}
		case ipBlack:
			return fakecf.Behavior{Blackhole: true}
		case ipReset:
			return fakecf.Behavior{Edge: fra, Reset: true}
		case ipBadCert:
			return fakecf.Behavior{Edge: bad}
		case ipHTTP1:
			return fakecf.Behavior{Edge: h1}
		case ipDrop:
			return fakecf.Behavior{Edge: fra, DropAfter: 150 * time.Millisecond}
		case ipSlow:
			return fakecf.Behavior{Edge: fra, Latency: 40 * time.Millisecond}
		}
		return fakecf.Behavior{} // refused
	})
	p, err := probe.New(probe.Config{SNI: fakecf.EdgeHost, RootCAs: ca.Pool, Dialer: n})
	if err != nil {
		t.Fatal(err)
	}
	return &env{ca: ca, fra: fra, net: n, prober: p}
}

func ctxT(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func wantKind(t *testing.T, err error, k probe.Kind) {
	t.Helper()
	if err == nil {
		t.Fatalf("got nil error, want %v", k)
	}
	if got := probe.KindOf(err); got != k {
		t.Fatalf("kind = %v (%v), want %v", got, err, k)
	}
}

func TestNewValidates(t *testing.T) {
	if _, err := probe.New(probe.Config{}); err == nil {
		t.Error("missing SNI accepted")
	}
	if _, err := probe.New(probe.Config{SNI: "x", Port: 70000}); err == nil {
		t.Error("bad port accepted")
	}
}

func TestHandshake(t *testing.T) {
	e := setup(t)
	hs, err := e.prober.Handshake(ctxT(t, 2*time.Second), ipGood)
	if err != nil {
		t.Fatal(err)
	}
	if hs.ALPN != "h2" || hs.Version != "TLS 1.3" || hs.Connect <= 0 || hs.TLS <= 0 {
		t.Fatalf("unexpected handshake %+v", hs)
	}

	hs, err = e.prober.Handshake(ctxT(t, 2*time.Second), ipSlow)
	if err != nil {
		t.Fatal(err)
	}
	if hs.Connect < 40*time.Millisecond {
		t.Errorf("connect time %v does not include simulated latency", hs.Connect)
	}
}

func TestHandshakeFailures(t *testing.T) {
	e := setup(t)
	cases := []struct {
		ip   netip.Addr
		kind probe.Kind
	}{
		{ipRefused, probe.KindRefused},
		{ipBlack, probe.KindTimeout},
		{ipReset, probe.KindTLS},
		{ipBadCert, probe.KindCert},
	}
	for _, c := range cases {
		_, err := e.prober.Handshake(ctxT(t, 200*time.Millisecond), c.ip)
		wantKind(t, err, c.kind)
	}
}

func TestHandshakeCanceled(t *testing.T) {
	e := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := e.prober.Handshake(ctx, ipBlack)
	wantKind(t, err, probe.KindCanceled)
}

func TestTrace(t *testing.T) {
	e := setup(t)
	tr, err := e.prober.Trace(ctxT(t, 2*time.Second), ipGood)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Colo != "FRA" || tr.Loc != "IR" || tr.ClientIP != "5.160.0.1" || tr.Host != fakecf.EdgeHost {
		t.Errorf("trace fields %+v", tr)
	}
	if tr.Proto != "HTTP/2.0" || tr.ALPN != "h2" || tr.HTTPInfo != "http/2" {
		t.Errorf("not HTTP/2: %+v", tr)
	}
	if tr.Connect <= 0 || tr.TTFB <= 0 {
		t.Errorf("missing timings: %+v", tr)
	}
}

func TestTraceHTTP1(t *testing.T) {
	e := setup(t)
	tr, err := e.prober.Trace(ctxT(t, 2*time.Second), ipHTTP1)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Proto != "HTTP/1.1" || tr.Colo != "AMS" {
		t.Errorf("got %+v", tr)
	}
}

func TestTraceBadCert(t *testing.T) {
	e := setup(t)
	_, err := e.prober.Trace(ctxT(t, 2*time.Second), ipBadCert)
	wantKind(t, err, probe.KindCert)
}

func TestHold(t *testing.T) {
	e := setup(t)
	h, err := e.prober.Hold(ctxT(t, 3*time.Second), ipGood, 300*time.Millisecond, 60*time.Millisecond, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if h.Proto != "HTTP/2.0" || h.Requests < 5 || h.Held < 300*time.Millisecond {
		t.Errorf("hold = %+v", h)
	}
}

func TestHoldDetectsDroppedConnection(t *testing.T) {
	e := setup(t)
	_, err := e.prober.Hold(ctxT(t, 3*time.Second), ipDrop, 600*time.Millisecond, 50*time.Millisecond, 300*time.Millisecond)
	if err == nil {
		t.Fatal("hold succeeded on a connection that gets dropped")
	}
	var pe *probe.Error
	if !errors.As(err, &pe) || pe.Op != probe.OpHold {
		t.Fatalf("error %v is not a hold error", err)
	}
}

func TestSpeed(t *testing.T) {
	e := setup(t)
	e.fra.DownRate = 4 << 20 // 4 MiB/s ≈ 33.5 Mbit/s
	r := e.prober.Speed(ctxT(t, 5*time.Second), ipGood, fakecf.SpeedHost, 1<<20, 256<<10, 3*time.Second)
	if r.DownErr != nil || r.UpErr != nil {
		t.Fatalf("errors: down=%v up=%v", r.DownErr, r.UpErr)
	}
	if r.Down.Bytes != 1<<20 || r.Down.Partial {
		t.Errorf("download %+v", r.Down)
	}
	if m := r.Down.Mbps(); m < 20 || m > 45 {
		t.Errorf("download rate %.1f Mbit/s, want about 33", m)
	}
	if r.Up.Bytes != 256<<10 || r.Up.Mbps() <= 0 {
		t.Errorf("upload %+v", r.Up)
	}
}

func TestSpeedPartial(t *testing.T) {
	e := setup(t)
	e.fra.DownRate = 256 << 10
	r := e.prober.Speed(ctxT(t, 5*time.Second), ipGood, fakecf.SpeedHost, 4<<20, 0, 400*time.Millisecond)
	if r.DownErr != nil {
		t.Fatal(r.DownErr)
	}
	if !r.Down.Partial || r.Down.Bytes <= 0 || r.Down.Bytes >= 4<<20 {
		t.Errorf("expected a partial download, got %+v", r.Down)
	}
}

func TestSpeedUnreachable(t *testing.T) {
	e := setup(t)
	r := e.prober.Speed(ctxT(t, 2*time.Second), ipRefused, fakecf.SpeedHost, 1024, 1024, time.Second)
	wantKind(t, r.DownErr, probe.KindRefused)
	wantKind(t, r.UpErr, probe.KindRefused)
}

func TestOrigin(t *testing.T) {
	e := setup(t)
	e.fra.OriginDelay = 20 * time.Millisecond
	u, _ := url.Parse("https://" + fakecf.OriginHost + "/xhttp?x=1")
	o, err := e.prober.Origin(ctxT(t, 5*time.Second), ipGood, u, 3, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.TTFB) != 3 || o.Status != 200 {
		t.Fatalf("origin = %+v", o)
	}
	for _, d := range o.TTFB {
		if d < 20*time.Millisecond {
			t.Errorf("TTFB %v does not include origin delay", d)
		}
	}
}

func TestOriginUnreachable(t *testing.T) {
	e := setup(t)
	e.fra.OriginStatus = 522
	u, _ := url.Parse("https://" + fakecf.OriginHost + "/")
	_, err := e.prober.Origin(ctxT(t, 5*time.Second), ipGood, u, 2, time.Second)
	wantKind(t, err, probe.KindHTTP)
}

func TestKindString(t *testing.T) {
	if probe.KindTimeout.String() != "timeout" || probe.Kind(200).String() != "kind(200)" {
		t.Error("unexpected kind names")
	}
}
