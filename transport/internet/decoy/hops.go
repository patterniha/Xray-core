package decoy

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

const (
	// no timer re-measure in practice: two failures or a reach re-measure sooner
	ttlLifetime = 6 * time.Hour
	// a path is measured again after this long at the earliest: when the measurement found
	// no hop, or after ttlFailLimit failed connections
	ttlRetry     = 30 * time.Second
	ttlNearest   = 4
	ttlMargin    = 2
	ttlMaxMargin = 8
	ttlFailLimit = 2
	ttlWait      = 4 * time.Second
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

// ttlEntry is one server path: hop is the measured server hop (0 = not measurable), at the
// time of the measurement, until its expiry, busy is open while a measurement runs.
type ttlEntry struct {
	hop, margin, fails int
	// guessed: hop is a neighbour's, not measured for this server
	guessed bool
	// optionsBad: a decoy with IP options reached the server
	optionsBad bool
	at, until  time.Time
	busy       chan struct{}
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
	// nets: the last measured hop per server network, the first guess for its other addresses
	nets map[string]netHop
	now  func() time.Time
	wait time.Duration
}

type netHop struct {
	hop int
	at  time.Time
}

// netOf returns the network part of a key: the local IP and the server's /24 (IPv6: /48).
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

var ttls = newTTLCache()

func newTTLCache() *ttlCache {
	return &ttlCache{nets: map[string]netHop{}, m: map[string]*ttlEntry{}, now: time.Now, wait: ttlWait}
}

// ttlKey names a path by the local IP (a new network is a new key) and the server IP:port.
func ttlKey(local, remote net.Addr) string {
	ip := local.String()
	if a, ok := local.(*net.TCPAddr); ok {
		ip = a.IP.String()
	}
	return ip + ">" + remote.String()
}

// decoyTTL returns the TTL for a decoy to key's server, 0 when none can work. A miss runs
// measure once, other callers wait for it for at most c.wait.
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
	margin, optionsBad := ttlMargin, false
	if e != nil {
		// what the connections taught outlives the expiry
		margin, optionsBad = e.margin, e.optionsBad
	}
	for k, o := range c.m {
		if o.busy == nil && now.Sub(o.at) > 2*ttlLifetime {
			delete(c.m, k)
		}
	}
	network := netOf(key)
	// a server never seen, with a measured neighbour: start from the neighbour's hop without
	// probing. Wrong guesses stay with this server: a reach lowers only its TTL, and two
	// failures make it measure for itself.
	if h, ok := c.nets[network]; ok && e == nil && now.Sub(h.at) <= ttlLifetime {
		e = &ttlEntry{hop: h.hop, margin: ttlMargin, guessed: true, at: now, until: now.Add(ttlLifetime)}
		c.m[key] = e
		c.mu.Unlock()
		errors.LogInfo(context.Background(), "Decoy222: server hop ", h.hop, " for ", key, ", taken from ", network)
		return e.ttl()
	}
	e = &ttlEntry{margin: margin, optionsBad: optionsBad, busy: make(chan struct{})}
	c.m[key] = e
	c.mu.Unlock()
	hop := measure()
	c.mu.Lock()
	defer c.mu.Unlock()
	e.hop, e.at = max(hop, 0), c.now()
	e.until = e.at.Add(ttlLifetime)
	switch {
	case hop < 0:
		// the connection that measured was closed under it: the next one measures
		e.until = e.at
	case hop == 0:
		// lost probes or a socket error: not a fact about the path
		e.until = e.at.Add(ttlRetry)
	}
	if hop > 0 && network != "" {
		c.nets[network] = netHop{hop: hop, at: e.at}
	}
	close(e.busy)
	e.busy = nil
	return e.ttl()
}

// settled returns key's entry unless it is missing or still being measured.
func (c *ttlCache) settled(key string) *ttlEntry {
	if e := c.m[key]; e != nil && e.busy == nil {
		return e
	}
	return nil
}

// reached: TTL used got to the server, so go below it. The same TTL counts once, and the
// TTL stays 1 or more: with no decoy nothing could lower the margin again.
func (c *ttlCache) reached(key string, used int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.settled(key); e != nil && e.ttl() > 0 {
		e.margin = max(e.margin, min(e.hop-used+1, ttlMaxMargin, e.hop-1))
	}
}

// failed: the connection died or stayed silent after the decoy. The second one in a row
// expires the entry ttlRetry after its measurement, and takes back one step of a margin
// reaches raised: a TTL below the middlebox fails the same way, and nothing else raises it.
// A connection that used another TTL than the current one is ignored.
func (c *ttlCache) failed(key string, used int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.settled(key); e != nil && used == e.ttl() {
		e.fails++
		if e.fails >= ttlFailLimit {
			e.fails, e.margin = 0, max(e.margin-1, ttlMargin)
			if retry := e.at.Add(ttlRetry); e.guessed {
				// a guess that fails is measured on the next dial
				e.until = time.Time{}
			} else if retry.Before(e.until) {
				e.until = retry
			}
		}
	}
}

// optionsReached: a decoy with IP options got to the server, so they drop nothing here.
func (c *ttlCache) optionsReached(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.settled(key); e != nil {
		e.optionsBad = true
	}
}

func (c *ttlCache) optionsWork(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[key]
	return e == nil || !e.optionsBad
}

func (c *ttlCache) worked(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.settled(key); e != nil {
		e.fails = 0
	}
}
