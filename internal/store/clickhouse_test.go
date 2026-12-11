package store

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseIPOrCIDRRange(t *testing.T) {
	s, e, isRange, err := parseIPOrCIDRRange("192.168.1.5")
	if err != nil || isRange {
		t.Fatalf("unexpected single IP result: isRange=%v err=%v", isRange, err)
	}
	if s.String() != "192.168.1.5" || !s.Equal(e) {
		t.Fatalf("unexpected single IP bounds: %s .. %s", s, e)
	}

	s4, e4, isRange4, err := parseIPOrCIDRRange("192.168.1.0/24")
	if err != nil || !isRange4 {
		t.Fatalf("unexpected IPv4 CIDR result: isRange=%v err=%v", isRange4, err)
	}
	if s4.String() != "192.168.1.0" || e4.String() != "192.168.1.255" {
		t.Fatalf("expected 192.168.1.0..192.168.1.255, got %s..%s", s4, e4)
	}

	s6, e6, isRange6, err := parseIPOrCIDRRange("2001:db8::/32")
	if err != nil || !isRange6 {
		t.Fatalf("unexpected IPv6 CIDR result: isRange=%v err=%v", isRange6, err)
	}
	if s6.String() != "2001:db8::" || e6.String() != "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff" {
		t.Fatalf("unexpected IPv6 range: %s..%s", s6, e6)
	}
}

func TestBuildFlowWhere(t *testing.T) {
	from := time.Date(2026, 1, 2, 3, 4, 45, 0, time.UTC)
	to := from.Add(time.Hour)

	where, args, err := buildFlowWhere(QueryFilter{From: from, To: to, Host: " router ", ProtocolVersion: "IPFIX", Proto: "tcp", NATOnly: true, Port: 443, IP: "10.0.0.0/8"}, rawSource)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"flow_end >= " + tsBound, "flow_end <= " + tsBound, "host = ?", "protocol_version = ?", "has_nat = 1", "src_port = ?", "proto = ?", "post_nat_dst_ip <= ?"} {
		if !strings.Contains(where, want) {
			t.Errorf("WHERE is missing %q: %s", want, where)
		}
	}
	if got := strings.Count(where, "?"); got != len(args) {
		t.Errorf("%d placeholders but %d args", got, len(args))
	}
	if args[0] != "2026-01-02 03:04:45.000" || args[1] != "2026-01-02 04:04:45.000" || args[2] != "router" || args[3] != "ipfix" {
		t.Errorf("unexpected args: %v", args[:4])
	}

	// The sub-second part of the window reaches the query: flow_end has
	// millisecond resolution, and a bound cut to whole seconds would start
	// the window early and end it short.
	_, args, err = buildFlowWhere(QueryFilter{From: from.Add(250 * time.Millisecond), To: to.Add(750 * time.Millisecond)}, rawSource)
	if err != nil {
		t.Fatal(err)
	}
	if args[0] != "2026-01-02 03:04:45.250" || args[1] != "2026-01-02 04:04:45.750" {
		t.Errorf("sub-second window was altered: %v", args[:2])
	}
}

func TestTimeBounds(t *testing.T) {
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cases := []struct {
		offset       time.Duration
		lower, upper string
	}{
		{0, "2026-01-02 03:04:05.000", "2026-01-02 03:04:05.000"},
		{123 * time.Millisecond, "2026-01-02 03:04:05.123", "2026-01-02 03:04:05.123"},
		// Finer than the column: no stored value lies inside the millisecond,
		// so the lower bound moves up and the upper bound down.
		{123*time.Millisecond + 400*time.Microsecond, "2026-01-02 03:04:05.124", "2026-01-02 03:04:05.123"},
		{999*time.Millisecond + 1, "2026-01-02 03:04:06.000", "2026-01-02 03:04:05.999"},
	}
	for _, tc := range cases {
		ts := base.Add(tc.offset)
		if got := lowerBound(ts); got != tc.lower {
			t.Errorf("lowerBound(+%s) = %s, want %s", tc.offset, got, tc.lower)
		}
		if got := upperBound(ts); got != tc.upper {
			t.Errorf("upperBound(+%s) = %s, want %s", tc.offset, got, tc.upper)
		}
	}

	// Bounds are rendered in UTC whatever zone the time carries.
	est := time.FixedZone("EST", -5*3600)
	if got := lowerBound(base.In(est)); got != "2026-01-02 03:04:05.000" {
		t.Errorf("lowerBound in another zone = %s", got)
	}
}

func TestBuildRollupUnion(t *testing.T) {
	aligned := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	mid := aligned.Add(45 * time.Second)

	cases := []struct {
		name       string
		from, to   time.Time
		wantRollup int
		wantRaw    int
	}{
		// The closing edge always comes from the raw table, because the window
		// includes flows ending exactly at to.
		{"minute aligned", aligned, aligned.Add(time.Hour), 1, 1},
		{"partial both edges", mid, aligned.Add(time.Hour + 30*time.Second), 1, 2},
		{"aligned start partial end", aligned, aligned.Add(10*time.Minute + 20*time.Second), 1, 1},
		{"partial start aligned end", mid, aligned.Add(10 * time.Minute), 1, 2},
		{"within one minute", mid, mid.Add(10 * time.Second), 0, 1},
		{"one aligned minute", aligned, aligned.Add(time.Minute), 1, 1},
		{"empty", aligned, aligned, 0, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expr, args, err := buildRollupUnion(QueryFilter{From: tc.from, To: tc.to}, tc.from, tc.to)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Count(expr, "FROM flows_1m"); got != tc.wantRollup {
				t.Errorf("rollup branches = %d, want %d: %s", got, tc.wantRollup, expr)
			}
			if got := strings.Count(expr, "FROM flows "); got != tc.wantRaw {
				t.Errorf("raw branches = %d, want %d: %s", got, tc.wantRaw, expr)
			}
			if got := strings.Count(expr, "?"); got != len(args) {
				t.Errorf("%d placeholders but %d args: %s", got, len(args), expr)
			}
		})
	}

	// Filters apply to every branch, and each branch carries their args.
	expr, args, err := buildRollupUnion(QueryFilter{Host: "router", Proto: "tcp", NATOnly: true}, mid, aligned.Add(2*time.Hour+5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(expr, "host = ?"); got != 3 {
		t.Errorf("host filter on %d branches, want 3: %s", got, expr)
	}
	if got := strings.Count(expr, "?"); got != len(args) {
		t.Errorf("%d placeholders but %d args: %s", got, len(args), expr)
	}

	// Raw branches keep the sub-second part of the window; the rollup branch
	// is bounded by whole minutes.
	subFrom := mid.Add(300 * time.Millisecond)
	subTo := aligned.Add(time.Hour + 30*time.Second + 700*time.Millisecond)
	expr, args, err = buildRollupUnion(QueryFilter{}, subFrom, subTo)
	if err != nil {
		t.Fatal(err)
	}
	wantArgs := []any{
		aligned.Add(time.Minute), aligned.Add(time.Hour), // rollup: whole minutes
		"2026-01-02 03:00:45.300", "2026-01-02 03:01:00.000", // raw head
		"2026-01-02 04:00:00.000", "2026-01-02 04:00:30.700", // raw tail
	}
	if len(args) != len(wantArgs) {
		t.Fatalf("args = %v, want %v", args, wantArgs)
	}
	for i := range wantArgs {
		if args[i] != wantArgs[i] {
			t.Errorf("arg %d = %v, want %v (%s)", i, args[i], wantArgs[i], expr)
		}
	}
	if got := strings.Count(expr, "flow_end >= "+tsBound); got != 2 {
		t.Errorf("raw branches with a millisecond lower bound = %d, want 2: %s", got, expr)
	}

	// The rollup path must reject filters only the raw table can answer.
	if _, _, err := buildRollupUnion(QueryFilter{Port: 443}, mid, mid.Add(time.Hour)); err == nil {
		t.Error("port filter accepted for the rollup union")
	}

	if got := ceilMinute(mid); !got.Equal(aligned.Add(time.Minute)) {
		t.Errorf("ceilMinute(%s) = %s", mid, got)
	}
	if got := ceilMinute(aligned); !got.Equal(aligned) {
		t.Errorf("ceilMinute(aligned minute) = %s", got)
	}
}

func TestInvalidFiltersAreMarked(t *testing.T) {
	for _, f := range []QueryFilter{
		{IP: "not-an-ip"},
		{IP: "10.0.0.0/99"},
		{Proto: "nonsense"},
		{Proto: "300"},
	} {
		_, _, err := buildFlowWhere(f, rawSource)
		if !errors.Is(err, ErrInvalidFilter) {
			t.Errorf("%+v: err = %v, want ErrInvalidFilter", f, err)
		}
	}
}

func TestStatsSourceSelection(t *testing.T) {
	if src := statsSourceFor(QueryFilter{Host: "router", Proto: "tcp", NATOnly: true, ProtocolVersion: "nfv9"}); !src.rollup {
		t.Error("host/proto/version/NAT filters should be answered from the rollup")
	}
	for _, f := range []QueryFilter{{IP: "10.0.0.1"}, {Port: 443}} {
		if src := statsSourceFor(f); src.rollup {
			t.Errorf("%+v needs columns only the raw table has", f)
		}
		// Asking the rollup for them anyway must fail loudly, not match nothing.
		if _, _, err := buildFlowWhere(f, rollupSource); err == nil {
			t.Errorf("%+v was accepted for the rollup", f)
		}
	}
}

func TestFillTimeSeries(t *testing.T) {
	from := time.Date(2026, 1, 2, 3, 0, 30, 0, time.UTC)
	to := from.Add(4 * time.Minute)
	at := func(min int) time.Time { return time.Date(2026, 1, 2, 3, min, 0, 0, time.UTC) }

	got := fillTimeSeries([]TimeBucket{
		{Timestamp: at(1), Flows: 3, Bytes: 300},
		{Timestamp: at(4), Flows: 1, Bytes: 50},
	}, from, to, 60)

	if len(got) != 5 {
		t.Fatalf("got %d buckets, want 5 (03:00..03:04)", len(got))
	}
	wantFlows := []uint64{0, 3, 0, 0, 1}
	for i, b := range got {
		if !b.Timestamp.Equal(at(i)) || b.Flows != wantFlows[i] {
			t.Errorf("bucket %d = %s flows=%d", i, b.Timestamp, b.Flows)
		}
	}

	if got := fillTimeSeries(nil, from, to, 60); len(got) != 5 {
		t.Errorf("an empty result should still yield 5 zero buckets, got %d", len(got))
	}

	// A range with too many buckets is returned as-is rather than exploded.
	rows := []TimeBucket{{Timestamp: at(1), Flows: 3}}
	if got := fillTimeSeries(rows, from, from.Add(10*365*24*time.Hour), 60); len(got) != 1 {
		t.Errorf("oversized range was filled to %d buckets", len(got))
	}
}

func TestBucketCountStaysBounded(t *testing.T) {
	for _, d := range []time.Duration{15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour, 90 * 24 * time.Hour, 366 * 24 * time.Hour} {
		from := time.Unix(1700000000, 0)
		n := int(d.Seconds()) / chooseBucketSeconds(from, from.Add(d))
		if n > 400 {
			t.Errorf("window %v produces %d buckets", d, n)
		}
	}
}

func TestRunLimited(t *testing.T) {
	var running, peak, done atomic.Int32
	task := func(ctx context.Context) error {
		n := running.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		time.Sleep(5 * time.Millisecond)
		running.Add(-1)
		done.Add(1)
		return nil
	}
	tasks := make([]func(context.Context) error, 12)
	for i := range tasks {
		tasks[i] = task
	}
	if err := runLimited(context.Background(), 3, tasks...); err != nil {
		t.Fatal(err)
	}
	if done.Load() != 12 || peak.Load() > 3 {
		t.Errorf("done=%d peak=%d", done.Load(), peak.Load())
	}

	// The first failure is returned and cancels a task that is still running.
	// Every task here has a slot of its own. A task that blocks until it is
	// cancelled must never be able to keep the failing task from running:
	// that is a deadlock in the test, not something runLimited can resolve.
	boom := errors.New("boom")
	var cancelled atomic.Int32
	started := make(chan struct{})
	err := runLimited(context.Background(), 2,
		func(ctx context.Context) error { close(started); <-ctx.Done(); cancelled.Add(1); return ctx.Err() },
		func(ctx context.Context) error { <-started; return boom },
	)
	if !errors.Is(err, boom) {
		t.Errorf("err = %v, want boom", err)
	}
	if cancelled.Load() != 1 {
		t.Errorf("running task saw %d cancellations, want 1", cancelled.Load())
	}

	// With tasks queued behind a single slot, the first failure is still the
	// one reported: tasks cancelled while waiting do not replace it.
	err = runLimited(context.Background(), 1,
		func(ctx context.Context) error { return boom },
		func(ctx context.Context) error { return boom },
		func(ctx context.Context) error { return boom },
	)
	if !errors.Is(err, boom) {
		t.Errorf("queued tasks: err = %v, want boom", err)
	}
}

func TestDatabaseNameIsValidated(t *testing.T) {
	for _, name := range []string{"netflow", "flows_prod", "_x1"} {
		if _, err := (Config{Database: name}).withDefaults(); err != nil {
			t.Errorf("%q rejected: %v", name, err)
		}
	}
	for _, name := range []string{"net`flow", "a b", "1abc", "x;DROP DATABASE y", "a.b"} {
		if _, err := (Config{Database: name}).withDefaults(); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
	cfg, _ := (Config{}).withDefaults()
	if cfg.Database != "netflow" || cfg.Username != "netflow" || cfg.Addr != "127.0.0.1:9000" {
		t.Errorf("defaults = %+v", cfg)
	}
}
