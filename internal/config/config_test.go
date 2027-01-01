package config

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPresetsAreValid(t *testing.T) {
	for _, m := range []Mode{Quick, Smart, Full, Test} {
		c := Default(m)
		if err := c.Validate(); err != nil {
			t.Errorf("%s preset invalid: %v", m, err)
		}
		if c.Mode != m {
			t.Errorf("%s preset has mode %s", m, c.Mode)
		}
	}
}

func TestPresetOrdering(t *testing.T) {
	q, s, f := Default(Quick), Default(Smart), Default(Full)
	if q.Rounds >= s.Rounds || s.Rounds >= f.Rounds {
		t.Error("rounds should grow with thoroughness")
	}
	if q.Hold >= s.Hold || s.Hold >= f.Hold {
		t.Error("hold should grow with thoroughness")
	}
	if q.SampleBlocks == 0 || s.SampleBlocks != 0 {
		t.Error("quick should sample, smart should sweep everything")
	}
}

func TestParseMode(t *testing.T) {
	smart := " SMART "
	for in, want := range map[string]Mode{"quick": Quick, smart: Smart, "full": Full} {
		if got, err := ParseMode(in); err != nil || got != want {
			t.Errorf("ParseMode(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := ParseMode("test"); err == nil {
		t.Error("test is not a scan mode")
	}
}

func TestSpeedSet(t *testing.T) {
	c := Default(Smart)
	if c.SpeedSet() != 15 {
		t.Errorf("SpeedSet = %d, want 15 for top 10", c.SpeedSet())
	}
	c.SpeedCount = 4
	if c.SpeedSet() != 4 {
		t.Errorf("explicit SpeedSet = %d", c.SpeedSet())
	}
}

func TestValidateCollectsErrors(t *testing.T) {
	c := Default(Smart)
	c.SNI = "https://example.com/"
	c.Port = 0
	c.Rounds = 0
	c.MaxLoss = 2
	c.Origin, _ = url.Parse("http://example.com")
	err := c.Validate()
	if err == nil {
		t.Fatal("invalid config accepted")
	}
	for _, want := range []string{"--sni", "--port", "--rounds", "--max-loss", "--origin"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %s: %v", want, err)
		}
	}
}

func TestValidateNormalizesFloors(t *testing.T) {
	c := Default(Smart)
	c.Concurrency = 4
	c.Timeout = 500 * time.Millisecond
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.MinConcurrency != 4 || c.MinTimeout != 500*time.Millisecond {
		t.Errorf("floors not clamped: minConc=%d minTimeout=%v", c.MinConcurrency, c.MinTimeout)
	}
}

func TestValidateHost(t *testing.T) {
	for _, ok := range []string{"example.com", "a-b.example.co.uk", "localhost", "x_y.example.com."} {
		if err := ValidateHost(ok); err != nil {
			t.Errorf("ValidateHost(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "https://x.com", "x.com/path", "x.com:443", "a..b", "ex ample.com", "é.com"} {
		if err := ValidateHost(bad); err == nil {
			t.Errorf("ValidateHost(%q) accepted", bad)
		}
	}
}
