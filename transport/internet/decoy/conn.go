//go:build linux || windows

package decoy

import (
	"bytes"
	"context"
	gonet "net"
	"slices"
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
	hopWait         = 500 * time.Millisecond
	hopWaitMost     = 2500 * time.Millisecond
)

var (
	hopCoarse = []int{4, 8, 12, 16, 20, 24}
	// for servers farther than those. Linux and Android send their packets with TTL 64
	hopFar = []int{28, 32, 36, 40, 48, 64}
)

var ipOptionNops = []byte{1, 1, 1, 1}

func (c *decoyConn) TcpMaskConn() {}

func (c *decoyConn) RawConn() net.Conn { return c.Conn }

func (c *decoyConn) SyscallConn() (syscall.RawConn, error) { return c.raw, nil }

func (c *decoyConn) Write(p []byte) (int, error) {
	phase, before := c.phase.Load(), len(c.held)
	if phase == 2 || len(p) == 0 || phase == 1 && before == 0 && isChangeCipherSpec(p) {
		return c.Conn.Write(p)
	}
	c.held = append(c.held, p...)
	b, at := c.held, 0
	if phase == 1 && len(b) >= 6 && isChangeCipherSpec(b[:6]) {
		at = 6
	}
	// freedom writes what it reads from the app's connection, often one packet of a ClientHello at a time
	if partialHello(b[at:]) {
		return len(p), nil
	}
	c.held = nil
	c.phase.Store(phase + 1)
	var n int
	var err error
	// the second ClientHello comes after a HelloRetryRequest
	if phase == 0 || secondHelloAt(b) >= 0 {
		n, err = c.spoof(b, at, phase == 0)
	} else {
		n, err = c.Conn.Write(b)
	}
	return max(0, n-before), err
}

func (c *decoyConn) unchanged(p []byte, why string) (int, error) {
	if c.opt.strict {
		c.Conn.Close()
		// the caller often logs only the read side's "use of closed network connection"
		errors.LogWarning(c.ctx, "Decoy222 strict: closed the connection to ", c.addr, ", ", why)
		return 0, errors.New("Decoy222 strict: closed the connection to ", c.addr, ", ", why)
	}
	n, err := c.Conn.Write(p)
	if err != nil {
		// often the server closed the connection before the distance to it was known
		errors.LogWarning(c.ctx, "Decoy222: nothing sent to ", c.addr, ", ", err)
		return n, err
	}
	Count("unchanged")
	errors.LogWarning(c.ctx, "Decoy222: sent unchanged to ", c.addr, ", ", why)
	return n, nil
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
// firewall that did not see it first lets nothing through. Some servers don't confirm what
// comes after a missing byte. They get the first part by the system's timers only, after about
// five round trips, and the answer takes one more. rttUs is 0 when it was not measured, as after
// a lost SYN: Windows may send the rest, or repeat it, only after 3 s then.
func silentWait(rttUs uint32) time.Duration {
	most := 4500 * time.Millisecond
	if rttUs == 0 {
		return most
	}
	return min(max(time.Second, 8*time.Duration(rttUs)*time.Microsecond), most)
}

// giveUp closes the connection after silentWait: a new one is faster than waiting for it.
func (c *decoyConn) giveUp() {
	c.reported.Store(true)
	Count("noreply")
	errors.LogWarning(c.ctx, "Decoy222: closed the connection to ", c.addr, ", no answer after the decoy sent with ", c.drop)
	ttls.failed(c.key, c.drop)
	c.Close()
}

// CloseSilent is giveUp for embed, which has no decoyConn. Called before the first bytes go out,
// it closes conn after silentWait when nothing came back.
func CloseSilent(ctx context.Context, conn net.Conn, raw syscall.RawConn) {
	wait, silent := watchSilent(raw)
	if silent == nil {
		return
	}
	time.AfterFunc(wait, func() {
		if silent() {
			Count("noreply")
			errors.LogWarning(ctx, "Decoy222 embed: closed the connection to ", conn.RemoteAddr(), ", no answer after the decoy")
			conn.Close()
		}
	})
}

func ttlSockopt(ipv6 bool) (level, opt int) {
	if ipv6 {
		return syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS
	}
	return syscall.IPPROTO_IP, syscall.IP_TTL
}

// autoTTL measures how far the server is and stays ttlMargin below.
func (c *decoyConn) autoTTL() int {
	return ttls.decoyTTL(c.key, func(near int) int {
		hop := measureHop(c.ctx, c.raw, c.LocalAddr(), c.addr, c.controllers, near)
		errors.LogDebug(c.ctx, "Decoy222: hop ", hop, " for ", c.addr)
		return hop
	})
}

func MeasureHop(ctx context.Context, conn net.Conn) int {
	sc, ok := conn.(syscall.Conn)
	addr, isTCP := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || !isTCP {
		return -1
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return -1
	}
	return measureHop(ctx, raw, conn.LocalAddr(), addr, nil, 0)
}

// measureHop returns the lowest TTL whose SYN completes, 0 when none does, -1 when the real
// socket is closed already. The probes leave from its local IP to take its route.
func measureHop(ctx context.Context, raw syscall.RawConn, local net.Addr, remote *net.TCPAddr, controllers []Controller, near int) int {
	rttUs, prepare, err := hopRoute(ctx, raw, remote.IP.To4() == nil)
	if err != nil {
		return -1
	}
	d := gonet.Dialer{KeepAlive: -1}
	if la, ok := local.(*net.TCPAddr); ok {
		d.LocalAddr = &gonet.TCPAddr{IP: la.IP, Zone: la.Zone}
	}
	rtt := time.Duration(rttUs) * time.Microsecond
	if rtt == 0 {
		// the check of near would wait hopWaitMost for a server that is farther
		near = 0
	}
	dial := func(ctx context.Context, ttl int) bool {
		d := d
		d.Control = func(network, address string, rc syscall.RawConn) error {
			for _, ctl := range controllers {
				if err := ctl(network, address, rc); err != nil {
					return err
				}
			}
			var err error
			if cerr := rc.Control(func(fd uintptr) { err = prepare(fd, ttl) }); cerr != nil {
				return cerr
			}
			return err
		}
		conn, err := d.DialContext(ctx, "tcp", remote.String())
		if err != nil {
			return false
		}
		// linger 0: a reset, so no probe stays half open at the server or in TIME_WAIT
		_ = conn.(*gonet.TCPConn).SetLinger(0)
		conn.Close()
		return true
	}
	return searchHop(near, func(ttls []int) int { return hopRound(context.WithoutCancel(ctx), rtt, ttls, dial) })
}

// searchHop finds the lowest TTL that completes: a coarse round, another one for a far server,
// then the TTLs up to its answer. round gives the lowest TTL of its list that connected, 0 when
// none did. Most servers are as far as the closest IP known, near, and one round of three probes
// confirms that. One probe lost never gives a decoy that reaches the server.
func searchHop(near int, round func(ttls []int) int) int {
	hop, low := 0, near-ttlMargin
	if low > 0 {
		if hop = round([]int{low, low, near + 1}); hop == near+1 {
			return near
		}
	}
	// this one is nearer if low connected, else farther
	nearer := hop > 0
	for _, coarse := range [][]int{hopCoarse, hopFar} {
		coarse = slices.DeleteFunc(slices.Clone(coarse), func(ttl int) bool { return (ttl < low) != nearer })
		if found := round(coarse); found > 0 {
			hop = found
			break
		}
	}
	for hop > 0 {
		below := 0
		for _, ttl := range slices.Concat(hopCoarse, hopFar) {
			if ttl < hop {
				below = ttl
			}
		}
		// both ends go out again: below connects if its probe was lost before
		var fine []int
		for ttl := max(below, ttlNearest-1); ttl <= hop; ttl++ {
			fine = append(fine, ttl)
		}
		switch found := round(fine); {
		case found == 0:
			// not even hop came back, so this round is lost: the decoy takes below
			return below + ttlMargin
		case found > below:
			return found
		}
		hop = below
	}
	return 0
}

// hopTime is how long a round lasts: a probe completes one round trip after it left.
func hopTime(rtt time.Duration) time.Duration {
	return min(max(hopWait, 2*rtt+100*time.Millisecond), hopWaitMost)
}

// hopRound dials once with each TTL, all at the same time, and returns the lowest that connected.
// A probe that dies on the way gets no answer, so a round takes all of hopTime: a late answer looks
// the same until it comes, and a low TTL missed gives a decoy that reaches the server. rtt is 0 when
// it was not measured: the first answer tells it then, and may take hopWaitMost.
func hopRound(ctx context.Context, rtt time.Duration, ttls []int, dial func(ctx context.Context, ttl int) bool) int {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	start, wait := time.Now(), hopWaitMost
	if rtt > 0 {
		wait = hopTime(rtt)
	}
	end := time.AfterFunc(wait, cancel)
	defer end.Stop()
	got := make(chan int, len(ttls))
	for _, ttl := range ttls {
		go func() {
			if !dial(ctx, ttl) {
				ttl = 0
			}
			got <- ttl
		}()
	}
	hop := 0
	for range ttls {
		ttl := <-got
		if ttl == 0 {
			continue
		}
		if rtt == 0 {
			rtt = time.Since(start)
			end.Reset(hopTime(rtt) - rtt)
		}
		if hop == 0 || ttl < hop {
			hop = ttl
		}
	}
	return hop
}
