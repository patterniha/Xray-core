package decoy

import (
	"context"
	"math/bits"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

const (
	ttlLifetime    = 6 * time.Hour
	ttlRetry       = 30 * time.Second
	ttlNearest     = 4
	ttlMargin      = 2
	ttlMaxMargin   = 8
	ttlFailLimit   = 2
	ttlStrikeLimit = 2
	// a search takes 5 s on a slow line
	ttlWait = 6 * time.Second
	// searches at a time: some lines drop the SYNs above a budget of about 150
	ttlSearches = 6
)

type ttlEntry struct {
	hop, margin, fails, strikes int
	// guessed: taken from another port or only checked, not searched for
	guessed bool
	// bad: the decoy reached the server. gone: given up after decoys that got no answer
	bad, gone [dropKinds]bool
	at, until time.Time
	busy      chan struct{}
}

func (e *ttlEntry) ttl() int {
	if e.hop < ttlNearest || e.hop-e.margin < 1 {
		return 0
	}
	return e.hop - e.margin
}

type ttlCache struct {
	mu sync.Mutex
	m  map[string]*ttlEntry
	// the last hop measured for each server IP
	hops  map[hopKey]lastHop
	now   func() time.Time
	wait  time.Duration
	slots chan struct{}
}

// hopKey is the IP of a server and the local address it is reached from.
type hopKey struct {
	local, server netip.Addr
}

type lastHop struct {
	hop int
	at  time.Time
}

func hopKeyOf(key string) hopKey {
	local, remote, _ := strings.Cut(key, ">")
	from, _ := netip.ParseAddr(local)
	to, _ := netip.ParseAddrPort(remote)
	return hopKey{from, to.Addr()}
}

func newTTLCache() *ttlCache {
	return &ttlCache{hops: map[hopKey]lastHop{}, m: map[string]*ttlEntry{}, now: time.Now, wait: ttlWait, slots: make(chan struct{}, ttlSearches)}
}

func ttlKey(local, remote net.Addr) string {
	ip := local.String()
	if a, ok := local.(*net.TCPAddr); ok {
		ip = a.IP.String()
	}
	return ip + ">" + remote.String()
}

// decoyTTL returns the TTL for a decoy, 0 when none is known. measure gets the hop to expect, 0
// when nothing tells.
func (c *ttlCache) decoyTTL(key string, measure func(near int) int) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[key]
	for e != nil && e.busy != nil {
		busy, late := e.busy, false
		c.mu.Unlock()
		select {
		case <-busy:
		case <-time.After(c.wait):
			late = true
		}
		c.mu.Lock()
		if late {
			return e.ttl()
		}
	}
	now := c.now()
	if e != nil && !now.After(e.until) {
		return e.ttl()
	}
	c.prune(now)
	if e == nil {
		e = &ttlEntry{margin: ttlMargin}
	} else if now.Sub(e.at) >= ttlLifetime {
		// a drop given up gets another try
		e.gone, e.strikes = [dropKinds]bool{}, 0
	}
	c.m[key] = e
	e.busy = make(chan struct{})
	hop, near := c.search(key, e, measure)
	e.until, e.guessed = e.at.Add(ttlLifetime), hop == near
	if hop <= 0 {
		// nothing learned, what was known stays
		e.until, e.guessed = e.at.Add(ttlRetry), true
		if hop < 0 {
			// the next connection measures
			e.until = e.at.Add(-1)
		}
		hop = max(e.hop, near)
	}
	if hop != e.hop {
		e.hop, e.margin, e.strikes = hop, ttlMargin, 0
	}
	e.fails = 0
	close(e.busy)
	e.busy = nil
	return e.ttl()
}

// search returns the hop of e's server, 0 when it is not found and -1 when the connection is
// closed, and the hop expected before. e.at becomes the time of the measurement.
func (c *ttlCache) search(key string, e *ttlEntry, measure func(near int) int) (hop, near int) {
	server := hopKeyOf(key)
	near, sure := c.expected(e, server)
	if !sure {
		c.mu.Unlock()
		slot := false
		select {
		case c.slots <- struct{}{}:
			slot = true
		case <-time.After(c.wait):
		}
		c.mu.Lock()
		// the searches before this one may have told more
		near, sure = c.expected(e, server)
		if slot && !sure {
			c.mu.Unlock()
			hop = measure(near)
			c.mu.Lock()
			if hop > 0 {
				c.hops[server] = lastHop{hop: hop, at: c.now()}
			}
		}
		if slot {
			<-c.slots
		}
	}
	e.at = c.now()
	if sure {
		hop, e.at = near, c.hops[server].at
		errors.LogDebug(context.Background(), "Decoy222: hop ", hop, " for ", key[strings.Index(key, ">")+1:], " taken from another port")
	}
	return hop, near
}

// expected returns how far the server should be, 0 when nothing tells, and whether that is
// sure enough without a measurement. It is when the same IP was measured for another port. The
// closest other IP only tells where a search starts: even two IPs of one network can have
// different routes.
func (c *ttlCache) expected(e *ttlEntry, server hopKey) (hop int, sure bool) {
	switch {
	case e.hop > 0 && e.until.IsZero():
		return 0, false
	case e.hop > 0:
		return e.hop, false
	case c.hops[server].hop > 0:
		return c.hops[server].hop, true
	}
	return c.closest(server), false
}

// closest returns the hop of the known IP with the most leading bits in common, of several the one
// measured last, and 0 when none is known.
func (c *ttlCache) closest(server hopKey) int {
	var near lastHop
	most, ip := -1, server.server.As16()
	for k, h := range c.hops {
		if k.local != server.local {
			continue
		}
		same, other := 0, k.server.As16()
		for i := range ip {
			n := bits.LeadingZeros8(ip[i] ^ other[i])
			if same += n; n < 8 {
				break
			}
		}
		if same > most || same == most && h.at.After(near.at) {
			most, near = same, h
		}
	}
	return near.hop
}

func (c *ttlCache) prune(now time.Time) {
	for k, e := range c.m {
		if e.busy == nil && now.Sub(e.at) > 2*ttlLifetime {
			delete(c.m, k)
		}
	}
	for k, h := range c.hops {
		if now.Sub(h.at) > ttlLifetime {
			delete(c.hops, k)
		}
	}
}

func (c *ttlCache) settled(key string) *ttlEntry {
	if e := c.m[key]; e != nil && e.busy == nil {
		return e
	}
	return nil
}

// reached: the decoy got to the server. The TTL goes down and the hop is measured afresh.
func (c *ttlCache) reached(key string, d decoyDrop) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.settled(key)
	switch {
	case e == nil:
	case d.kind != dropTTL:
		e.bad[d.kind] = true
	case d.ttl <= e.ttl():
		e.margin = min(e.hop-d.ttl+1, ttlMaxMargin, e.hop-1)
		e.until = time.Time{}
		delete(c.hops, hopKeyOf(key))
	}
}

func (c *ttlCache) works(key string, kind dropMode) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[key]
	return e == nil || !e.bad[kind] && !e.gone[kind]
}

// failed counts a decoy that got no answer. ttlFailLimit in a row move the TTL one hop nearer
// to the server, or give a drop without a TTL up; the TTL drop is given up once ttlStrikeLimit
// TTLs ended that way (a box that kills flows over a low TTL). The hop is measured afresh unless
// that was just done.
func (c *ttlCache) failed(key string, d decoyDrop) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.settled(key)
	if e == nil || d.kind == dropTTL && d.ttl != e.ttl() {
		return
	}
	if e.fails++; e.fails < ttlFailLimit {
		return
	}
	e.fails = 0
	if d.kind == dropTTL {
		// always another TTL: the connections of one burst fail together and count once
		if e.margin--; e.margin < 1 {
			e.margin = ttlMargin
		}
		if e.guessed || c.now().Sub(e.at) > ttlRetry {
			e.until = time.Time{}
		}
		if e.strikes++; e.strikes < ttlStrikeLimit {
			return
		}
		e.strikes = 0
	}
	e.gone[d.kind] = true
	server := key[strings.Index(key, ">")+1:]
	errors.LogWarning(context.Background(), "Decoy222: no answer from ", server, " after several decoys sent with ", d, ", auto tries another drop")
}

func (c *ttlCache) worked(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.settled(key); e != nil {
		e.fails, e.strikes = 0, 0
	}
}

// forgive: every drop was given up here, so the cause was likely not the drop.
func (c *ttlCache) forgive(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.m[key]; e != nil {
		e.gone, e.strikes = [dropKinds]bool{}, 0
	}
}
