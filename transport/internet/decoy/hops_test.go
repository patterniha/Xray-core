package decoy

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

func fakeHop(hop int, calls *atomic.Int32) func() int {
	return func() int {
		calls.Add(1)
		return hop
	}
}

func TestDecoyTTLMeasuresOnceAndCaches(t *testing.T) {
	c := newTTLCache()
	var calls atomic.Int32
	for i := 0; i < 2; i++ {
		if got := c.decoyTTL("k", fakeHop(19, &calls)); got != 17 {
			t.Fatalf("call %d: got %d, want 17", i, got)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("measured %d times", calls.Load())
	}
}

func TestDecoyTTLSingleFlight(t *testing.T) {
	c := newTTLCache()
	var calls atomic.Int32
	measure := func() int {
		calls.Add(1)
		time.Sleep(50 * time.Millisecond)
		return 19
	}
	var wg sync.WaitGroup
	got := make([]int, 10)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i] = c.decoyTTL("k", measure)
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("measured %d times", calls.Load())
	}
	for i, ttl := range got {
		if ttl != 17 {
			t.Fatalf("caller %d got %d", i, ttl)
		}
	}
	c = newTTLCache()
	c.wait = 10 * time.Millisecond
	go c.decoyTTL("k", measure)
	time.Sleep(5 * time.Millisecond)
	if ttl := c.decoyTTL("k", measure); ttl != 0 {
		t.Fatalf("a waiter past c.wait must give up, got %d", ttl)
	}
}

func TestDecoyTTLTooNearOrUnknown(t *testing.T) {
	var calls atomic.Int32
	for _, hop := range []int{3, 0} {
		if got := newTTLCache().decoyTTL("k", fakeHop(hop, &calls)); got != 0 {
			t.Fatalf("hop %d: got %d, want 0", hop, got)
		}
	}
}

func TestDecoyTTLReachedStepsDownThenGivesUp(t *testing.T) {
	c := newTTLCache()
	var calls atomic.Int32
	measure := fakeHop(12, &calls)
	if got := c.decoyTTL("k", measure); got != 10 {
		t.Fatalf("got %d", got)
	}
	c.reached("k", c.m["k"].ttl())
	if got := c.decoyTTL("k", measure); got != 9 {
		t.Fatalf("after a reach: got %d", got)
	}
	for i := 0; i < 6; i++ {
		c.reached("k", c.m["k"].ttl())
	}
	if got := c.decoyTTL("k", measure); got != 4 {
		t.Fatalf("margin capped at %d: got %d", ttlMaxMargin, got)
	}
	c.m["k"].hop = 5
	if got := c.decoyTTL("k", measure); got != 0 {
		t.Fatalf("hop 5, margin 8: got %d", got)
	}
	if calls.Load() != 1 {
		t.Fatalf("measured %d times", calls.Load())
	}
}

func TestDecoyTTLFailsInvalidate(t *testing.T) {
	c := newTTLCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	var calls atomic.Int32
	measure := fakeHop(19, &calls)
	c.decoyTTL("k", measure)
	c.failed("k", c.m["k"].ttl())
	c.worked("k")
	c.failed("k", c.m["k"].ttl())
	if c.decoyTTL("k", measure); calls.Load() != 1 {
		t.Fatalf("a success between two fails must keep the entry, measured %d times", calls.Load())
	}
	c.failed("k", c.m["k"].ttl())
	if c.decoyTTL("k", measure); calls.Load() != 1 {
		t.Fatalf("no re-measure within %v of the last one, measured %d times", ttlRetry, calls.Load())
	}
	now = now.Add(ttlRetry + time.Second)
	if got := c.decoyTTL("k", measure); got != 17 || calls.Load() != 2 {
		t.Fatalf("two fails in a row must re-measure: got %d, measured %d times", got, calls.Load())
	}
	c.reached("k", c.m["k"].ttl())
	now = now.Add(ttlLifetime + time.Second)
	if got := c.decoyTTL("k", measure); got != 16 || calls.Load() != 3 {
		t.Fatalf("a re-measure keeps the margin a reach raised: got %d, measured %d times", got, calls.Load())
	}
}

func TestDecoyTTLFailsTakeBackTheMargin(t *testing.T) {
	c := newTTLCache()
	var calls atomic.Int32
	measure := fakeHop(12, &calls)
	c.decoyTTL("k", measure)
	for i := 0; i < 6; i++ {
		c.reached("k", c.m["k"].ttl())
	}
	for want := 5; want <= 10; want++ {
		c.failed("k", c.m["k"].ttl())
		c.failed("k", c.m["k"].ttl())
		if got := c.m["k"].ttl(); got != want {
			t.Fatalf("two fails take back one step of the margin: got %d, want %d", got, want)
		}
	}
	c.failed("k", c.m["k"].ttl())
	c.failed("k", c.m["k"].ttl())
	if got := c.m["k"].ttl(); got != 10 {
		t.Fatalf("the margin never drops below %d: got TTL %d", ttlMargin, got)
	}
}

func TestDecoyTTLFailedMeasureRetriesSoon(t *testing.T) {
	c := newTTLCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	var calls atomic.Int32
	c.decoyTTL("k", fakeHop(0, &calls))
	if got := c.decoyTTL("k", fakeHop(19, &calls)); got != 0 || calls.Load() != 1 {
		t.Fatalf("within %v: got %d, measured %d times", ttlRetry, got, calls.Load())
	}
	now = now.Add(ttlRetry + time.Second)
	if got := c.decoyTTL("k", fakeHop(19, &calls)); got != 17 {
		t.Fatalf("a failed measurement must be retried after %v: got %d", ttlRetry, got)
	}
	c.decoyTTL("near", fakeHop(3, &calls))
	n := calls.Load()
	now = now.Add(ttlRetry + time.Second)
	if c.decoyTTL("near", fakeHop(3, &calls)); calls.Load() != n {
		t.Fatal("a measured near server is a fact, not retried early")
	}
}

func TestOptionsReachedOutlivesTheExpiry(t *testing.T) {
	c := newTTLCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	var calls atomic.Int32
	if !c.optionsWork("k") {
		t.Fatal("an unknown path may try IP options")
	}
	c.decoyTTL("k", fakeHop(3, &calls))
	c.optionsReached("k")
	now = now.Add(ttlLifetime + time.Second)
	c.decoyTTL("k", fakeHop(3, &calls))
	if c.optionsWork("k") || calls.Load() != 2 {
		t.Fatalf("IP options that reached the server must stay off, measured %d times", calls.Load())
	}
}

func TestDecoyTTLExpires(t *testing.T) {
	c := newTTLCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	var calls atomic.Int32
	c.decoyTTL("k", fakeHop(19, &calls))
	now = now.Add(ttlLifetime)
	c.decoyTTL("k", fakeHop(19, &calls))
	if calls.Load() != 1 {
		t.Fatal("a fresh entry must not be measured again")
	}
	now = now.Add(time.Second)
	c.decoyTTL("k", fakeHop(19, &calls))
	if calls.Load() != 2 {
		t.Fatal("an expired entry must be measured again")
	}
}

func TestTTLKeySeparatesNetworks(t *testing.T) {
	remote := &net.TCPAddr{IP: net.IP{1, 2, 3, 4}, Port: 443}
	a := ttlKey(&net.TCPAddr{IP: net.IP{10, 0, 0, 2}, Port: 1000}, remote)
	b := ttlKey(&net.TCPAddr{IP: net.IP{10, 0, 0, 2}, Port: 2000}, remote)
	c := ttlKey(&net.TCPAddr{IP: net.IP{192, 168, 1, 5}, Port: 1000}, remote)
	if a != b || a == c || a != "10.0.0.2>1.2.3.4:443" {
		t.Fatalf("%q %q %q", a, b, c)
	}
}

func TestDrop(t *testing.T) {
	if (decoyDrop{}).usable(false) || (decoyDrop{kind: dropOptions}).usable(true) || (decoyDrop{kind: dropTTL}).usable(false) {
		t.Error("nothing, IPv6 options and TTL 0 can't drop")
	}
	if !(decoyDrop{kind: dropTTL, ttl: 3}).usable(true) || !(decoyDrop{kind: dropOptions}).usable(false) || !(decoyDrop{kind: dropMD5}).usable(true) {
		t.Error("TTL, IPv4 options and MD5 drop")
	}
}

func TestNeighbourGuess(t *testing.T) {
	c := newTTLCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	var calls atomic.Int32
	first, second := "10.0.0.2>1.2.3.4:443", "10.0.0.2>1.2.3.9:8443"
	if got := c.decoyTTL(first, fakeHop(19, &calls)); got != 17 || calls.Load() != 1 {
		t.Fatalf("first server: TTL %d, measured %d times", got, calls.Load())
	}
	if got := c.decoyTTL(second, fakeHop(12, &calls)); got != 17 || calls.Load() != 1 {
		t.Fatalf("a neighbour in the /24 starts from the measured hop without probing: TTL %d, measured %d times", got, calls.Load())
	}
	// other networks measure for themselves
	for _, key := range []string{"10.0.0.2>1.2.4.9:443", "192.168.1.5>1.2.3.9:443"} {
		n := calls.Load()
		if c.decoyTTL(key, fakeHop(19, &calls)); calls.Load() != n+1 {
			t.Fatalf("%s must be measured", key)
		}
	}
	// a wrong guess stays with its server: a reach lowers only its TTL
	c.reached(second, 17)
	if a, b := c.m[first].ttl(), c.m[second].ttl(); a != 17 || b != 16 {
		t.Fatalf("after a reach on the guessed server: first %d, second %d", a, b)
	}
	// two failures make the guessed server measure for itself, at once
	n := calls.Load()
	c.failed(second, 16)
	c.failed(second, 16)
	if got := c.decoyTTL(second, fakeHop(12, &calls)); calls.Load() != n+1 || c.m[second].guessed {
		t.Fatalf("a failed guess must be measured on the next dial: TTL %d, measured %d more times", got, calls.Load()-n)
	}
	if got := c.m[first].ttl(); got != 17 {
		t.Fatalf("the first server changed to %d", got)
	}
	if netOf("k") != "" || netOf("a>[2001:db8:1:2::3]:443") != "a>2001:db8:1::" {
		t.Fatalf("netOf: %q %q", netOf("k"), netOf("a>[2001:db8:1:2::3]:443"))
	}
}
