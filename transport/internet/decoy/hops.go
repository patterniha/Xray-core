package decoy

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

const (
	ttlLifetime  = 6 * time.Hour
	ttlRetry     = 30 * time.Second
	ttlNearest   = 4
	ttlMargin    = 2
	ttlMaxMargin = 8
	ttlFailLimit = 2
	ttlWait      = 4 * time.Second
)

type ttlEntry struct {
	hop, margin, fails int
	guessed            bool
	bad                [dropKinds]bool
	at, until          time.Time
	busy               chan struct{}
}

func (e *ttlEntry) ttl() int {
	if e.hop < ttlNearest || e.hop-e.margin < 1 {
		return 0
	}
	return e.hop - e.margin
}

type ttlCache struct {
	mu   sync.Mutex
	m    map[string]*ttlEntry
	nets map[string]netHop
	now  func() time.Time
	wait time.Duration
}

type netHop struct {
	hop int
	at  time.Time
}

func netOf(key string) string {
	local, remote, found := strings.Cut(key, ">")
	host, _, err := net.SplitHostPort(remote)
	ip := net.ParseIP(host)
	if !found || err != nil || ip == nil {
		return ""
	}
	bits, size := 24, 32
	if ip.To4() == nil {
		bits, size = 48, 128
	}
	return local + ">" + ip.Mask(net.CIDRMask(bits, size)).String()
}

func newTTLCache() *ttlCache {
	return &ttlCache{nets: map[string]netHop{}, m: map[string]*ttlEntry{}, now: time.Now, wait: ttlWait}
}

func ttlKey(local, remote net.Addr) string {
	ip := local.String()
	if a, ok := local.(*net.TCPAddr); ok {
		ip = a.IP.String()
	}
	return ip + ">" + remote.String()
}

func (c *ttlCache) decoyTTL(key string, measure func() int) int {
	c.mu.Lock()
	e := c.m[key]
	now := c.now()
	if e != nil && e.busy != nil {
		busy := e.busy
		c.mu.Unlock()
		select {
		case <-busy:
		case <-time.After(c.wait):
			return 0
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return e.ttl()
	}
	if e != nil && !now.After(e.until) {
		defer c.mu.Unlock()
		return e.ttl()
	}
	margin, bad := ttlMargin, [dropKinds]bool{}
	if e != nil {
		margin, bad = e.margin, e.bad
	}
	c.prune(now)
	network := netOf(key)
	if h, ok := c.nets[network]; ok && e == nil {
		e = &ttlEntry{hop: h.hop, margin: ttlMargin, guessed: true, at: now, until: now.Add(ttlLifetime)}
		c.m[key] = e
		c.mu.Unlock()
		errors.LogDebug(context.Background(), "Decoy222: hop ", h.hop, " for ", key[strings.Index(key, ">")+1:], " taken from a neighbour")
		return e.ttl()
	}
	e = &ttlEntry{margin: margin, bad: bad, busy: make(chan struct{})}
	c.m[key] = e
	c.mu.Unlock()
	hop := measure()
	c.mu.Lock()
	defer c.mu.Unlock()
	e.hop, e.at = max(hop, 0), c.now()
	e.until = e.at.Add(ttlLifetime)
	switch {
	case hop < 0:
		e.until = e.at
	case hop == 0:
		e.until = e.at.Add(ttlRetry)
	}
	if hop > 0 && network != "" {
		c.nets[network] = netHop{hop: hop, at: e.at}
	}
	close(e.busy)
	e.busy = nil
	return e.ttl()
}

func (c *ttlCache) prune(now time.Time) {
	for k, e := range c.m {
		if e.busy == nil && now.Sub(e.at) > 2*ttlLifetime {
			delete(c.m, k)
		}
	}
	for k, h := range c.nets {
		if now.Sub(h.at) > ttlLifetime {
			delete(c.nets, k)
		}
	}
}

func (c *ttlCache) settled(key string) *ttlEntry {
	if e := c.m[key]; e != nil && e.busy == nil {
		return e
	}
	return nil
}

func (c *ttlCache) reached(key string, d decoyDrop) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.settled(key)
	switch {
	case e == nil:
	case d.kind != dropTTL:
		e.bad[d.kind] = true
	case e.ttl() > 0:
		e.margin = max(e.margin, min(e.hop-d.ttl+1, ttlMaxMargin, e.hop-1))
	}
}

func (c *ttlCache) works(key string, kind dropMode) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[key]
	return e == nil || !e.bad[kind]
}

func (c *ttlCache) failed(key string, used int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.settled(key); e != nil && used == e.ttl() {
		e.fails++
		if e.fails >= ttlFailLimit {
			e.fails, e.margin = 0, max(e.margin-1, ttlMargin)
			if retry := e.at.Add(ttlRetry); e.guessed {
				e.until = time.Time{}
			} else if retry.Before(e.until) {
				e.until = retry
			}
		}
	}
}

func (c *ttlCache) worked(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.settled(key); e != nil {
		e.fails = 0
	}
}
