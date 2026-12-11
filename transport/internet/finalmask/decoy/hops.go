package decoy

import (
	"strconv"
	"sync"
	"time"
)

const (
	hopLifetime   = time.Hour
	hopFirstProbe = 8
	hopMostTTL    = 64
	hopMargin     = 2
)

type decoyDrop struct {
	kind dropMode
	ttl  int
}

func (d decoyDrop) String() string {
	switch d.kind {
	case dropTTL:
		return "TTL " + strconv.Itoa(d.ttl)
	case dropOptions:
		return "IP options"
	case dropMD5:
		return "TCP MD5"
	}
	return "nothing"
}

func (d decoyDrop) usable(ipv6 bool) bool {
	switch d.kind {
	case dropTTL:
		return d.ttl > 0
	case dropOptions:
		return !ipv6
	case dropMD5:
		return true
	}
	return false
}

type hopEntry struct {
	lo, hi     int
	md5Bad     bool
	optionsBad bool
	lastUsed   time.Time
}

func (e *hopEntry) converged() bool {
	return e.hi > 0 && e.hi-e.lo <= 1
}

type hopCache struct {
	mu  sync.Mutex
	m   map[string]*hopEntry
	now func() time.Time
}

var hops = newHopCache()

func newHopCache() *hopCache {
	return &hopCache{m: map[string]*hopEntry{}, now: time.Now}
}

func (h *hopCache) entry(key string) *hopEntry {
	now := h.now()
	for k, e := range h.m {
		if now.Sub(e.lastUsed) > hopLifetime {
			delete(h.m, k)
		}
	}
	e := h.m[key]
	if e == nil {
		e = &hopEntry{}
		h.m[key] = e
	}
	e.lastUsed = now
	return e
}

func (h *hopCache) probeTTL(key string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.entry(key)
	switch {
	case e.converged():
		return 0
	case e.hi == 0 && e.lo == 0:
		return hopFirstProbe
	case e.hi == 0 && e.lo >= hopMostTTL:
		return 0
	case e.hi == 0:
		return min(2*e.lo, hopMostTTL)
	}
	return (e.lo + e.hi) / 2
}

func (h *hopCache) learn(key string, ttl int, reached bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.entry(key)
	if reached {
		if e.hi == 0 || ttl < e.hi {
			e.hi = ttl
		}
		if e.lo >= e.hi {
			e.lo = 0
		}
		return
	}
	e.lo = max(e.lo, ttl)
	if e.hi > 0 && e.hi <= e.lo {
		e.hi = 0
	}
}

func (h *hopCache) drop(key string, ipv6, md5 bool) decoyDrop {
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.entry(key)
	ttl := e.lo
	if e.converged() {
		ttl = e.hi - hopMargin
	}
	switch {
	case ttl > 0:
		return decoyDrop{kind: dropTTL, ttl: ttl}
	case md5 && !e.md5Bad:
		return decoyDrop{kind: dropMD5}
	case !ipv6 && !e.optionsBad:
		return decoyDrop{kind: dropOptions}
	}
	return decoyDrop{}
}

func (h *hopCache) reached(key string, d decoyDrop) {
	switch d.kind {
	case dropTTL:
		h.learn(key, d.ttl, true)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.entry(key)
	switch d.kind {
	case dropMD5:
		e.md5Bad = true
	case dropOptions:
		e.optionsBad = true
	}
}
