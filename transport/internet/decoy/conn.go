//go:build linux || windows

package decoy

import (
	"bytes"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

var decoyVerdictWait = 3 * time.Second

var ttls = newTTLCache()

const (
	decoyQueueWait  = time.Second
	decoyPoll       = time.Millisecond
	decoyAckWait    = 5 * time.Second
	decoySettle     = 30 * time.Millisecond
	decoySettleMost = 500 * time.Millisecond
	hopLast         = 30
	hopFineTries    = 2
	hopWait         = 2500 * time.Millisecond
	hopGrace        = 20 * time.Millisecond
)

var hopCoarse = []int{4, 6, 12, 20, 24}

var ipOptionNops = []byte{1, 1, 1, 1}

func (c *decoyConn) TcpMaskConn() {}

func (c *decoyConn) SetDecoyHello(hello func(name string, below int) []byte) { c.opt.hello = hello }

func (c *decoyConn) RawConn() net.Conn { return c.Conn }

func (c *decoyConn) SyscallConn() (syscall.RawConn, error) { return c.raw, nil }

func (c *decoyConn) Write(p []byte) (int, error) {
	if c.phase.CompareAndSwap(0, 1) {
		return c.spoof(p, 0, true)
	}
	// the second ClientHello, after a HelloRetryRequest
	if c.phase.Load() == 1 && !isChangeCipherSpec(p) {
		c.phase.Store(2)
		if at := secondHelloAt(p); at >= 0 {
			return c.spoof(p, at, false)
		}
	}
	return c.Conn.Write(p)
}

func (c *decoyConn) unchanged(p []byte, why string) (int, error) {
	if c.opt.strict {
		c.Conn.Close()
		// the caller often logs only the read side's "use of closed network connection"
		errors.LogWarning(c.ctx, "Decoy222 strict: closed the connection to ", c.addr, ", ", why)
		return 0, errors.New("Decoy222 strict: closed the connection to ", c.addr, ", ", why)
	}
	Count("unchanged")
	errors.LogWarning(c.ctx, "Decoy222: sent unchanged to ", c.addr, ", ", why)
	return c.Conn.Write(p)
}

// A TLS 1.3 ServerHello echoes the session ID of the ClientHello it answers. A TLS 1.2
// server picks its own, so only the decoy's ID proves anything.
func (c *decoyConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if sid := c.sid.Swap(nil); sid != nil && bytes.Equal(helloSessionID(p[:n]), *sid) {
			c.reportReached()
		}
	}
	return n, err
}

func (c *decoyConn) pickDrop() (decoyDrop, bool) {
	if c.opt.drop.kind != dropAuto {
		return c.opt.drop, c.usable(c.opt.drop)
	}
	ttl := c.autoTTL()
	for range 2 {
		if ttl > 0 && ttls.works(c.key, dropTTL) {
			return decoyDrop{kind: dropTTL, ttl: ttl}, true
		}
		for kind := dropTTL + 1; kind < dropKinds; kind++ {
			if d := (decoyDrop{kind: kind}); c.usable(d) && ttls.works(c.key, kind) {
				return d, true
			}
		}
		ttls.forgive(c.key)
	}
	return decoyDrop{}, false
}

// silentWait is how long the server may stay silent before the decoy counts as lost: a
// firewall that did not see it first lets nothing through. rttUs is 0 when it was not measured,
// the line may be slower than a second then.
func silentWait(rttUs uint32) time.Duration {
	if rttUs == 0 {
		return 3 * time.Second
	}
	return max(time.Second, 4*time.Duration(rttUs)*time.Microsecond)
}

// giveUp closes the connection after silentWait: a new one is faster than waiting for it.
func (c *decoyConn) giveUp() {
	c.reported.Store(true)
	Count("noreply")
	errors.LogWarning(c.ctx, "Decoy222: closed the connection to ", c.addr, ", no answer after the decoy sent with ", c.drop)
	ttls.failed(c.key, c.drop)
	c.Close()
}

func ttlSockopt(ipv6 bool) (level, opt int) {
	if ipv6 {
		return syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS
	}
	return syscall.IPPROTO_IP, syscall.IP_TTL
}

// searchHop finds the lowest TTL that completes: a coarse round, then every TTL below its
// answer. round gives the lowest TTL of its list that connected, 0 when none did.
func searchHop(round func(ttls []int) int) int {
	hop, below := round(hopCoarse), 0
	if hop == 0 {
		hop, below = round([]int{hopLast}), hopCoarse[len(hopCoarse)-1]
	}
	if hop == 0 {
		return 0
	}
	for _, ttl := range hopCoarse {
		if ttl < hop {
			below = ttl
		}
	}
	// per-flow load balancing gives one server several path lengths: two flows per TTL
	var fine []int
	for ttl := max(below+1, ttlNearest-1); ttl < hop; ttl++ {
		for range hopFineTries {
			fine = append(fine, ttl)
		}
	}
	if lower := round(fine); lower > 0 {
		hop = lower
	}
	return hop
}
