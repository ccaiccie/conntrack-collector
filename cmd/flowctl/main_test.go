package main

import (
	"strings"
	"testing"
	"time"

	"conntrack-collector/internal/model"
)

func TestParseTimeWindow(t *testing.T) {
	from, to, err := parseTimeWindow("", "2026-01-02 03:00:00", "2026-01-02 04:30:00")
	if err != nil {
		t.Fatalf("explicit window: %v", err)
	}
	if got := to.Sub(from); got != 90*time.Minute {
		t.Errorf("explicit window spans %s, want 1h30m", got)
	}

	// --last counts back from --to, or from now when --to is absent.
	from, to, err = parseTimeWindow("15m", "", "2026-01-02 04:30:00")
	if err != nil {
		t.Fatalf("--last with --to: %v", err)
	}
	if got := to.Sub(from); got != 15*time.Minute {
		t.Errorf("--last window spans %s, want 15m", got)
	}
	before := time.Now()
	from, to, err = parseTimeWindow("1h", "", "")
	if err != nil {
		t.Fatalf("--last: %v", err)
	}
	if to.Before(before) || to.Sub(from) != time.Hour {
		t.Errorf("--last 1h gave %s .. %s", from, to)
	}

	// A reversed window is a mistake to report, not to swap silently.
	_, _, err = parseTimeWindow("", "2026-01-02 05:00:00", "2026-01-02 04:00:00")
	if err == nil || !strings.Contains(err.Error(), "--from") {
		t.Errorf("--from after --to: err = %v", err)
	}
	// With no --to the window ends now, so a future --from is reversed too.
	future := time.Now().Add(time.Hour).Format(time.RFC3339)
	if _, _, err := parseTimeWindow("", future, ""); err == nil {
		t.Error("--from in the future with no --to was accepted")
	}
	// An empty window is allowed.
	if _, _, err := parseTimeWindow("", "2026-01-02 04:00:00", "2026-01-02 04:00:00"); err != nil {
		t.Errorf("--from equal to --to: %v", err)
	}
}

// The NAT column shows the original address and port on a side that was not
// translated, instead of an empty address and port 0.
func TestNATTuple(t *testing.T) {
	base := model.Flow{SrcIPStr: "192.168.1.10", SrcPort: 51000, DstIPStr: "203.0.113.5", DstPort: 443, HasNAT: true}

	snat := base
	snat.PostNATSrcIPStr, snat.PostNATSrcPort = "198.51.100.1", 40001
	if got, want := natTuple(snat), "198.51.100.1:40001 -> 203.0.113.5:443"; got != want {
		t.Errorf("SNAT only: %q, want %q", got, want)
	}

	dnat := base
	dnat.PostNATDstIPStr, dnat.PostNATDstPort = "10.0.0.80", 8443
	if got, want := natTuple(dnat), "192.168.1.10:51000 -> 10.0.0.80:8443"; got != want {
		t.Errorf("DNAT only: %q, want %q", got, want)
	}

	both := snat
	both.PostNATDstIPStr, both.PostNATDstPort = "10.0.0.80", 8443
	if got, want := natTuple(both), "198.51.100.1:40001 -> 10.0.0.80:8443"; got != want {
		t.Errorf("both: %q, want %q", got, want)
	}
}
