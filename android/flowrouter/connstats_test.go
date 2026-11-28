package main

import (
	"strings"
	"testing"
	"time"
)

func TestConnStatsReportsOnlyProblems(t *testing.T) {
	start := time.Unix(1000, 0)
	at := func(seconds float64) time.Time { return start.Add(time.Duration(seconds * float64(time.Second))) }

	healthy := newConnStats(start)
	healthy.sent(300, at(0))
	healthy.received(5000, at(0.1))
	healthy.sent(100, at(10))
	healthy.received(200, at(10.05))
	if line := healthy.report(routeWarp, "", "149.154.166.121:443", at(20)); line != "" {
		t.Fatalf("healthy connection reported: %s", line)
	}

	cases := []struct {
		name  string
		build func(*connStats)
		want  string
	}{
		{"no answer", func(s *connStats) { s.sent(64, at(0)); s.sent(300, at(1)) }, "no answer"},
		{"late answer", func(s *connStats) { s.sent(64, at(0)); s.received(100, at(3)) }, "late answer"},
		{"silent server", func(s *connStats) {
			s.sent(64, at(0))
			s.received(100, at(0.1))
			s.sent(80, at(30))
			s.sent(80, at(35))
		}, "server silent"},
		{"large download", func(s *connStats) { s.sent(64, at(0)); s.received(2<<20, at(0.1)) }, "download"},
	}
	for _, test := range cases {
		stats := newConnStats(start)
		test.build(stats)
		line := stats.report(routeWarp, "", "149.154.166.121:443", at(40))
		if !strings.Contains(line, test.want) {
			t.Errorf("%s: report %q, want %q", test.name, line, test.want)
		}
	}
}
