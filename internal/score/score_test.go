package score

import (
	"math"
	"net/netip"
	"testing"
	"time"
)

func ms(n int) time.Duration { return time.Duration(n) * time.Millisecond }

func base() Input {
	return Input{RTT: ms(60), P90: ms(70), Jitter: ms(5), Down: 20, Up: 8, Colo: ColoPreferred}
}

func TestScoreRange(t *testing.T) {
	w := DefaultWeights()
	s := Score(base(), w)
	if s <= 0 || s > 100 {
		t.Fatalf("score %v out of range", s)
	}
	perfect := Score(Input{Down: 1e9, Up: 1e9, Colo: ColoPreferred}, w)
	if perfect < 99 || perfect > 100 {
		t.Fatalf("perfect score %v", perfect)
	}
}

func TestScoreMonotonic(t *testing.T) {
	w := DefaultWeights()
	b := Score(base(), w)
	worse := []func(*Input){
		func(in *Input) { in.RTT, in.P90 = ms(120), ms(130) },
		func(in *Input) { in.P90 = ms(300) },
		func(in *Input) { in.Jitter = ms(50) },
		func(in *Input) { in.Loss = 0.1 },
		func(in *Input) { in.Down = 2 },
		func(in *Input) { in.Up = 1 },
		func(in *Input) { in.Colo = ColoOther },
	}
	for i, f := range worse {
		in := base()
		f(&in)
		if s := Score(in, w); s >= b {
			t.Errorf("case %d: worse input scored %v >= %v", i, s, b)
		}
	}
}

func TestLossIsMultiplicative(t *testing.T) {
	w := DefaultWeights()
	in := base()
	in.Loss = 1
	if s := Score(in, w); s != 0 {
		t.Fatalf("100%% loss scored %v", s)
	}
	in.Loss = 0.5
	if s, full := Score(in, w), Score(base(), w); math.Abs(s-full*0.25) > 1e-9 {
		t.Fatalf("50%% loss: %v, want %v", s, full*0.25)
	}
}

func TestUnmeasuredTermsAreSkipped(t *testing.T) {
	w := DefaultWeights()
	in := base()
	in.Down, in.Up = -1, -1
	s := Score(in, w)
	if s <= 0 || s > 100 {
		t.Fatalf("score without speed = %v", s)
	}
	// Adding a perfect origin raises the score; a terrible one lowers it.
	in.Origin = ms(1)
	hi := Score(in, w)
	in.Origin = ms(5000)
	lo := Score(in, w)
	if !(hi > s && lo < s) {
		t.Fatalf("origin term ignored: base %v, good %v, bad %v", s, hi, lo)
	}
}

func TestParseWeights(t *testing.T) {
	w, err := ParseWeights("latency=1, down=0.5,UP=0", DefaultWeights())
	if err != nil {
		t.Fatal(err)
	}
	if w.Latency != 1 || w.Down != 0.5 || w.Up != 0 || w.Jitter != DefaultWeights().Jitter {
		t.Fatalf("got %+v", w)
	}
	for _, bad := range []string{"speed=1", "latency", "latency=x", "latency=-1", "latency=0,jitter=0,down=0,up=0,colo=0,origin=0"} {
		if _, err := ParseWeights(bad, DefaultWeights()); err == nil {
			t.Errorf("ParseWeights(%q) succeeded", bad)
		}
	}
	round, err := ParseWeights(DefaultWeights().String(), Weights{})
	if err != nil || round != DefaultWeights() {
		t.Fatalf("String/Parse round trip: %+v %v", round, err)
	}
}

func TestMatchColo(t *testing.T) {
	pref := []string{"FRA", "ams"}
	if MatchColo("fra", pref) != ColoPreferred || MatchColo("AMS", pref) != ColoPreferred {
		t.Error("preferred colo not matched")
	}
	if MatchColo("LAX", pref) != ColoOther || MatchColo("", pref) != ColoUnknown {
		t.Error("wrong classification")
	}
}

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

func id(a netip.Addr) netip.Addr { return a }

func TestPickPer24(t *testing.T) {
	r := addrs("1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.2.1", "1.1.1.4", "1.1.3.1")
	got := Pick(r, id, 4, 2, 0)
	want := addrs("1.1.1.1", "1.1.1.2", "1.1.2.1", "1.1.3.1")
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestPickPer16RelaxesWhenShort(t *testing.T) {
	r := addrs("1.1.1.1", "1.1.2.1", "1.1.3.1", "2.2.1.1")
	got := Pick(r, id, 4, 1, 1)
	want := addrs("1.1.1.1", "1.1.2.1", "1.1.3.1", "2.2.1.1")
	if len(got) != 4 {
		t.Fatalf("got %v, want all four after relaxing", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order not preserved: %v", got)
		}
	}
	// With room to spare the /16 limit holds.
	got = Pick(r, id, 2, 1, 1)
	if len(got) != 2 || got[1] != netip.MustParseAddr("2.2.1.1") {
		t.Fatalf("per16 not honoured: %v", got)
	}
}

func TestPickEdgeCases(t *testing.T) {
	if Pick(addrs("1.1.1.1"), id, 0, 0, 0) != nil {
		t.Error("n=0 should return nil")
	}
	if got := Pick(addrs("1.1.1.1", "1.1.1.2"), id, 5, 0, 0); len(got) != 2 {
		t.Errorf("unlimited pick = %v", got)
	}
}
