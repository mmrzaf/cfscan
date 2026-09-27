package engine

import (
	"errors"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"cfscan/internal/probe"
)

func TestSuspectRoundTrip(t *testing.T) {
	start := time.Unix(1000, 123)
	o := outcome{
		ip:    netip.MustParseAddr("104.16.0.9"),
		err:   probe.NewError(probe.OpConnect, probe.KindTimeout, errors.New("i/o timeout")),
		start: start,
		end:   start.Add(time.Second),
	}
	back := newSuspect(o).outcome()
	if back.ip != o.ip || !back.start.Equal(o.start) || !back.end.Equal(o.end) || probe.KindOf(back.err) != probe.KindTimeout {
		t.Fatalf("round trip lost information: %+v", back)
	}
	if size := unsafe.Sizeof(suspect{}); size > 64 {
		t.Errorf("suspect is %d bytes; a full scan holds a million of them", size)
	}
}

func TestDefinitive(t *testing.T) {
	for k, want := range map[probe.Kind]bool{
		probe.KindRefused: true, probe.KindCert: true, probe.KindHTTP: true, probe.KindProtocol: true,
		probe.KindTimeout: false, probe.KindReset: false, probe.KindTLS: false, probe.KindOther: false,
	} {
		if got := definitive(probe.NewError(probe.OpConnect, k, errors.New("x"))); got != want {
			t.Errorf("definitive(%v) = %v, want %v", k, got, want)
		}
	}
}
