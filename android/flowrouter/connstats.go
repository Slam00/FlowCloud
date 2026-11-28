package main

import (
	"fmt"
	"net"
	"sync/atomic"
	"time"
)

// Per-connection diagnostics. The log keeps only flowRouterDiagnosticsLimit
// lines, so a relay is reported when it ends only if it says something about
// a problem: the server never answered, answered late, went silent while the
// app kept sending, or a large download (its rate shows media speed).
const (
	connLateAnswer    = 2 * time.Second
	connSilentAfter   = 3 * time.Second
	connLargeDownload = 1 << 20
)

type connStats struct {
	started   time.Time
	up, down  atomic.Int64
	firstDown atomic.Int64 // unix nanoseconds of the first byte from the server
	lastUp    atomic.Int64
	lastDown  atomic.Int64
}

func newConnStats(started time.Time) *connStats {
	return &connStats{started: started}
}

func (s *connStats) sent(n int, at time.Time) {
	if n > 0 {
		s.up.Add(int64(n))
		s.lastUp.Store(at.UnixNano())
	}
}

func (s *connStats) received(n int, at time.Time) {
	if n > 0 {
		s.down.Add(int64(n))
		s.firstDown.CompareAndSwap(0, at.UnixNano())
		s.lastDown.Store(at.UnixNano())
	}
}

// countingConn counts what is read from it: from the app on the client side,
// from the server on the upstream side.
type countingConn struct {
	net.Conn
	stats    *connStats
	upstream bool
}

func (c *countingConn) Read(buffer []byte) (int, error) {
	n, err := c.Conn.Read(buffer)
	if c.upstream {
		c.stats.received(n, time.Now())
	} else {
		c.stats.sent(n, time.Now())
	}
	return n, err
}

// CloseWrite keeps half-close working through the wrapper (closeWrite).
func (c *countingConn) CloseWrite() error {
	if writer, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite()
	}
	return c.Conn.Close()
}

// report returns the line to log when the relay ended, "" when it went well.
func (s *connStats) report(route routeKind, host, target string, ended time.Time) string {
	up, down := s.up.Load(), s.down.Load()
	lifetime := ended.Sub(s.started)
	first := time.Duration(0)
	if at := s.firstDown.Load(); at != 0 {
		first = time.Unix(0, at).Sub(s.started)
	}
	var problem string
	switch {
	case down == 0 && up > 0:
		problem = "no answer"
	case first > connLateAnswer:
		problem = "late answer"
	case s.lastDown.Load() != 0 && s.lastUp.Load()-s.lastDown.Load() > int64(connSilentAfter):
		problem = fmt.Sprintf("server silent for the last %s while the app sent",
			time.Duration(s.lastUp.Load()-s.lastDown.Load()).Round(100*time.Millisecond))
	case down >= connLargeDownload:
		seconds := lifetime.Seconds()
		if seconds <= 0 {
			seconds = 1
		}
		problem = fmt.Sprintf("download %.1f Mbit/s", float64(down)*8/seconds/1e6)
	default:
		return ""
	}
	return fmt.Sprintf("TCP %s %s: host=%s target=%s lived %s, up=%dB down=%dB, first answer %s",
		route, problem, host, target, lifetime.Round(100*time.Millisecond), up, down, orDash(roundOrEmpty(first)))
}

func roundOrEmpty(duration time.Duration) string {
	if duration <= 0 {
		return ""
	}
	return duration.Round(10 * time.Millisecond).String()
}
