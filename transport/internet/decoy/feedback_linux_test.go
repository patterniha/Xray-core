//go:build linux

package decoy

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// a second Close (very common: defer + explicit close) overwrites the good snapshot with nil.
func TestDoubleCloseLosesSnapshot(t *testing.T) {
	defer func(old *ttlCache) { ttls = old }(ttls)
	ttls = newTTLCache()
	ttls.m["k"] = &ttlEntry{hop: 19, margin: ttlMargin, at: time.Now(), until: time.Now().Add(ttlLifetime)}
	ln, conn, raw := loopbackConn(t, &net.Dialer{})
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := &decoyConn{Conn: conn, opt: &decoyOption{mode: dropAuto}, ctx: context.Background(), key: "k", used: 17, end: 5}
	before := tcpInfo(raw)
	conn.Write([]byte("decoy"))
	buf := make([]byte, 32)
	s.Read(buf)
	s.Write([]byte("answer to the decoy"))
	conn.Read(buf)
	c.Close()
	c.Close()
	c.watchDecoy(raw, before, decoyDrop{kind: dropTTL, ttl: 17}, 5)
	e := ttls.m["k"]
	if e.ttl() != 16 || e.fails != 0 {
		t.Fatalf("double Close: reach missed and/or counted failed: TTL %d, fails %d", e.ttl(), e.fails)
	}
}

// N parallel connections that all used the same TTL each raise the margin: one burst
// moves the TTL N steps instead of one.
func TestParallelReachesOvershoot(t *testing.T) {
	defer func(old *ttlCache) { ttls = old }(ttls)
	ttls = newTTLCache()
	ttls.m["k"] = &ttlEntry{hop: 19, margin: ttlMargin, at: time.Now(), until: time.Now().Add(ttlLifetime)}
	used := ttls.m["k"].ttl()
	var wg sync.WaitGroup
	for range 6 { // a browser opening 6 connections at once
		c := &decoyConn{opt: &decoyOption{mode: dropAuto}, ctx: context.Background(), key: "k", used: used}
		wg.Add(1)
		go func() { defer wg.Done(); c.reportReached(dropTTL) }()
	}
	wg.Wait()
	if got := ttls.m["k"].ttl(); got != used-1 {
		t.Fatalf("6 connections sent with TTL %d reached: TTL now %d, want %d", used, got, used-1)
	}
}

// for a server 4..8 hops away, reaches can push margin >= hop: ttl() is 0, no decoy is
// sent, so no failure can ever lower the margin, and re-measures carry it forward.
func TestMarginAtHopIsPermanent(t *testing.T) {
	c := newTTLCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	var calls atomic.Int32
	c.decoyTTL("k", fakeHop(6, &calls))
	for range 4 {
		c.reached("k", c.m["k"].ttl())
	}
	for i := range 5 {
		now = now.Add(ttlLifetime + time.Second)
		if got := c.decoyTTL("k", fakeHop(6, &calls)); got != 0 {
			return
		}
		t.Logf("re-measure %d: hop 6 margin %d -> TTL 0 (real SNI sent unchanged)", i, c.m["k"].margin)
	}
	t.Fatalf("stuck at TTL 0 after %d measurements", calls.Load())
}

// the client closing before the server answered (cancel, timeout of its own) counts as a
// failure of the TTL, the same as a censor reset.
func TestLocalCloseCountsAsFailure(t *testing.T) {
	defer func(old *ttlCache) { ttls = old }(ttls)
	ttls = newTTLCache()
	now := time.Now()
	ttls.m["k"] = &ttlEntry{hop: 19, margin: ttlMargin + 1, fails: 1, at: now, until: now.Add(ttlLifetime)}
	ln, conn, raw := loopbackConn(t, &net.Dialer{})
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close() // the server is alive, it just has not answered yet
	c := &decoyConn{Conn: conn, opt: &decoyOption{mode: dropAuto}, ctx: context.Background(), key: "k"}
	before := tcpInfo(raw)
	c.Close()
	c.verdict(raw, before, before)
	if e := ttls.m["k"]; e.fails != 1 || e.margin != ttlMargin+1 {
		t.Fatalf("a local close before any answer was judged: fails %d, margin %d, until-at %v", e.fails, e.margin, e.until.Sub(e.at))
	}
}

// a stale verdict from a connection sent before a re-measure lands on the new entry.
func TestStaleFailAfterRemeasure(t *testing.T) {
	c := newTTLCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	var calls atomic.Int32
	c.decoyTTL("k", fakeHop(19, &calls)) // conn 1 and 2 send with TTL 17
	now = now.Add(ttlLifetime + time.Second)
	c.decoyTTL("k", fakeHop(25, &calls)) // route changed, new entry, TTL 23
	c.failed("k", 17)                    // the old conns' verdicts arrive
	c.failed("k", 17)
	if e := c.m["k"]; e.until.Sub(e.at) != ttlLifetime {
		t.Fatalf("two verdicts about TTL 17 expired the fresh hop-25 entry: lifetime %v", e.until.Sub(e.at))
	}
}

// a connection closed before its measurement ran makes the path "unmeasurable" for
// ttlRetry: every connection in that window sends the real SNI unchanged.
func TestClosedConnPoisonsCache(t *testing.T) {
	defer func(old *ttlCache) { ttls = old }(ttls)
	ttls = newTTLCache()
	ln, conn, _ := loopbackConn(t, &net.Dialer{})
	_ = ln
	c := &decoyConn{Conn: conn, opt: &decoyOption{mode: dropAuto}, ctx: context.Background(), key: "k"}
	conn.Close()
	c.autoTTL()
	if e := ttls.m["k"]; e.until.After(e.at) {
		t.Fatalf("a locally closed conn recorded the path as unmeasurable: hop %d for %v", e.hop, e.until.Sub(e.at))
	}
}

// c.first is a plain bool; concurrent first Writes race and both may build a decoy plan.
func TestConcurrentFirstWrite(t *testing.T) {
	ln, conn, _ := loopbackConn(t, &net.Dialer{})
	go func() {
		s, err := ln.Accept()
		if err != nil {
			return
		}
		b := make([]byte, 64)
		for {
			if _, err := s.Read(b); err != nil {
				return
			}
		}
	}()
	c := &decoyConn{Conn: conn, opt: &decoyOption{mode: dropTTL, ttl: 5}, ctx: context.Background()}
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); c.Write([]byte("not a hello")) }()
	}
	wg.Wait()
}
