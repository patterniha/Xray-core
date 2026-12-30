//go:build linux || windows

package decoy

import (
	"bytes"
	"context"
	gonet "net"
	"runtime"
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
	// probe connections at a time: routers send single connections to one server different ways,
	// and those can differ by several hops
	hopPaths = 3
	// how many single bytes a probe sends first, each with a TTL hopPaths lower. With the
	// ClientHello before them they are the 10 packets that Linux sends without an answer
	pathTTLs = 9
	// the highest of these TTLs, and the one for servers that are farther
	pathNear, pathFar = 34, 60
	// then it sends the TTLs between the last one that arrived and the first missing one, each
	// hopCopies times, and the missing one again until there are pathAgain
	hopCopies, pathAgain = 2, 9
	// how long after the last answer of a server the next one may come, more on a slow line: some
	// servers hold every second one back for 40 ms
	hopSettle = 50 * time.Millisecond
	// the TTL of what has to arrive. Linux and Android send their packets with it
	fullTTL = 64
	// how long the rest of a ClientHello may take. The idle limit is a day where freedom splices
	helloWait = time.Minute
)

var (
	// the TTLs of single SYNs, for servers that do not answer the probes
	hopCoarse = []int{4, 8, 12, 16, 20, 24}
	hopFar    = []int{28, 32, 36, 40, 48, 64}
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
		if before == 0 {
			c.late = time.AfterFunc(helloWait, func() {
				if c.Close() == nil {
					errors.LogWarning(c.ctx, "Decoy222: closed the connection to ", c.addr, ", the rest of the ClientHello did not come")
				}
			})
		}
		return len(p), nil
	}
	if before > 0 {
		c.late.Stop()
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
// server picks its own, so only the decoy's ID proves anything. Nobody has the keys for that
// answer: without it the caller can still dial again.
func (c *decoyConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if sid := c.sid.Swap(nil); sid != nil && bytes.Equal(helloSessionID(p[:n]), *sid) {
			c.reportReached()
			c.Close()
			return 0, errors.New("Decoy222: the server answered the decoy")
		}
	}
	return n, err
}

func (c *decoyConn) reportReached() {
	if !c.reported.CompareAndSwap(false, true) {
		return
	}
	if c.sentAgain() {
		// a lower TTL would not change that
		Count("noswap")
		errors.LogWarning(c.ctx, "Decoy222: ", c.addr, " got the decoy with the resend: packets were lost and a firewall put its copy in, or this system copies what xray sends")
		return
	}
	errors.LogWarning(c.ctx, "Decoy222: the decoy sent with ", c.drop, " reached ", c.addr)
	if c.key != "" {
		Count("reached")
		ttls.reached(c.key, c.drop)
	}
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

// Watch is giveUp and watchLimit for embed. Called before the first bytes go out, it closes conn
// after silentWait when nothing came back. What it returns takes the place of conn.
func Watch(ctx context.Context, conn net.Conn, raw syscall.RawConn) net.Conn {
	c := &decoyConn{Conn: conn, ctx: ctx, raw: raw}
	c.phase.Store(2)
	wait, silent := watchSilent(raw)
	if silent == nil {
		return c
	}
	time.AfterFunc(wait, func() {
		if silent() {
			Count("noreply")
			errors.LogWarning(ctx, "Decoy222 embed: closed the connection to ", conn.RemoteAddr(), ", no answer after the decoy")
			c.Close()
			return
		}
		c.watchLimit("Decoy222 embed")
	})
	return c
}

func ttlSockopt(ipv6 bool) (level, opt int) {
	if ipv6 {
		return syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS
	}
	return syscall.IPPROTO_IP, syscall.IP_TTL
}

// autoTTL measures how far the server is and stays below.
func (c *decoyConn) autoTTL() int {
	return ttls.decoyTTL(c.key, func() int {
		hop := measureHop(c.ctx, c.raw, c.LocalAddr(), c.addr, c.controllers, c.opt)
		errors.LogDebug(c.ctx, "Decoy222: hop ", hop, " for ", c.addr)
		return hop
	})
}

func MeasureHop(ctx context.Context, conn net.Conn, opt *Option) int {
	sc, ok := conn.(syscall.Conn)
	addr, isTCP := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || !isTCP {
		return -1
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return -1
	}
	return measureHop(ctx, raw, conn.LocalAddr(), addr, nil, opt)
}

// measureHop returns how many hops the server is away on the shortest path found, 0 when that
// can't be told, -1 when the real socket is closed already. The probes leave from its local IP
// to take its route.
func measureHop(ctx context.Context, raw syscall.RawConn, local net.Addr, remote *net.TCPAddr, controllers []Controller, opt *decoyOption) int {
	ipv6 := remote.IP.To4() == nil
	rttUs, prepare, err := hopRoute(ctx, raw, ipv6)
	if err != nil {
		return -1
	}
	d := gonet.Dialer{KeepAlive: -1}
	if la, ok := local.(*net.TCPAddr); ok {
		d.LocalAddr = &gonet.TCPAddr{IP: la.IP, Zone: la.Zone}
	}
	dial := func(ctx context.Context, ttl int) (gonet.Conn, error) {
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
		return d.DialContext(ctx, "tcp", remote.String())
	}
	ctx, rtt := context.WithoutCancel(ctx), time.Duration(rttUs)*time.Microsecond
	hop, sure, limit := 0, false, 2*hopWaitMost
	if rtt > 0 {
		limit = 2 * hopTime(rtt)
	}
	// a probe takes three round trips and some more. A hex decoy may be no ClientHello
	if 4*rtt <= limit && opt.probeHello() != nil {
		// a lost SYN goes out again after a second
		hop, sure = pathHop(ctx, limit+time.Second, func(ctx context.Context, top int, first chan<- hopPath) hopPath {
			return probePath(ctx, dial, opt.probeHello(), top, first, rtt, ipv6)
		})
	}
	if sure {
		return hop
	}
	return searchHop(hop, func(ttls []int) int {
		return hopRound(ctx, rtt, ttls, func(ctx context.Context, ttl int) bool {
			conn, err := dial(ctx, ttl)
			if err != nil {
				return false
			}
			reset(conn)
			return true
		})
	})
}

// reset leaves no probe half open at the server or in TIME_WAIT.
func reset(conn gonet.Conn) {
	_ = conn.(*gonet.TCPConn).SetLinger(0)
	conn.Close()
}

// hopPath is what a probe connection told.
type hopPath struct {
	// the lowest TTL known to reach the server and the highest known not to, 0 when there is none
	hop, short int
	// open: the connection was made. exact: hop is the distance. farther: the server answered, but
	// no TTL reached it. last: no more comes from this probe
	open, exact, farther, last bool
}

// pathHop returns the lowest hop of hopPaths connections, 0 when none is known, and whether that
// is sure: else single SYNs have to tell more.
func pathHop(ctx context.Context, limit time.Duration, probe func(ctx context.Context, top int, first chan<- hopPath) hopPath) (hop int, sure bool) {
	open, exact := false, false
	for _, top := range []int{pathNear, pathFar} {
		ctx, cancel := context.WithTimeout(ctx, limit)
		got, start := make(chan hopPath, 2*hopPaths), time.Now()
		for i := range hopPaths {
			go func() {
				p := probe(ctx, top-i, got)
				p.last = true
				got <- p
			}()
		}
		var low hopPath
		told, reach, short := 0, 0, 0
		agreed, farther := false, false
		for left := hopPaths; left > 0; {
			p := <-got
			if !p.last {
				// the TTLs of the probes are one apart, so on ways of one length they tell the
				// hop together. Else the shortest is up to hopPaths-1 shorter: the margin covers it
				if told++; p.hop > 0 && (reach == 0 || p.hop < reach) {
					reach = p.hop
				}
				short = max(short, p.short)
				if told == hopPaths && reach == short+1 && marginFor(reach, true) >= hopPaths {
					agreed = true
					cancel()
				}
				continue
			}
			left--
			if p.hop > 0 && (low.hop == 0 || p.hop < low.hop || p.hop == low.hop && p.exact) {
				low = p
			}
			open, exact, farther = open || p.open, exact || p.exact, farther || p.farther
			if p.exact || p.farther {
				// the others get half as long again
				time.AfterFunc(max(time.Since(start)/2, hopSettle), cancel)
			}
		}
		cancel()
		switch {
		case low.exact:
			return low.hop, true
		case agreed:
			return reach, true
		case exact && low.short > 0:
			// one way is shorter than the one measured, by how much is not known
			return low.short + 1, true
		case low.hop > 0 || !farther:
			// where not even a connection gets through, as on a line that drops the SYNs above a
			// budget, single SYNs would only mislead
			return low.hop, !open
		}
	}
	return 0, false
}

// probePath sends the beginning of a ClientHello, then its next bytes one by one, from the TTL top
// down. The server confirms them in order, so the first one missing tells between which two TTLs
// its distance is, and first gets that. Then come a byte that surely arrives and those between,
// hopCopies times each, and now the number of answers tells. The TTLs only go down: a firewall may
// let nothing through after a byte that it did not see. The ClientHello never ends, the server
// just waits.
func probePath(ctx context.Context, dial func(ctx context.Context, ttl int) (gonet.Conn, error), hello []byte, top int, first chan<- hopPath, rtt time.Duration, ipv6 bool) (p hopPath) {
	if hello == nil {
		return p
	}
	start := time.Now()
	conn, err := dial(ctx, fullTTL)
	if err != nil {
		return p
	}
	p.open = true
	defer reset(conn)
	raw, err := conn.(syscall.Conn).SyscallConn()
	if err != nil {
		return p
	}
	defer func() { _ = setTTL(raw, fullTTL, ipv6) }()
	if rtt == 0 {
		rtt = time.Since(start)
	}
	wait, at := hopTime(rtt), 0
	// send returns once the bytes left this system: those after them have another TTL
	send := func(n int, ttls ...int) (s sentState, ok bool) {
		// what Windows and Linux send again must not reach the server
		defer func() { _ = setTTL(raw, 1, ipv6) }()
		for _, ttl := range ttls {
			if setTTL(raw, ttl, ipv6) != nil {
				return s, false
			}
			if _, err := conn.Write(hello[at : at+n]); err != nil {
				return s, false
			}
			at += n
			for deadline := time.Now().Add(wait); ; time.Sleep(decoyPoll) {
				if s, ok = probeState(raw, at); !ok || ctx.Err() != nil || time.Now().After(deadline) {
					return s, false
				}
				if s.sent == at {
					break
				}
			}
		}
		return s, true
	}
	// answers returns the state once no more of them come, and when the first one did
	answers := func(s sentState, least time.Duration) (sentState, time.Duration) {
		settle := min(max(hopSettle, rtt/2), hopWait)
		begin, took, old := time.Now(), time.Duration(0), s
		for since := begin; ; time.Sleep(decoyPoll) {
			now, ok := probeState(raw, at)
			if !ok || ctx.Err() != nil {
				return s, took
			}
			if now.acked != s.acked || now.late != s.late {
				since = time.Now()
			}
			s = now
			if after := time.Since(begin); took == 0 && after >= least && (s.acked > old.acked || s.late > old.late) {
				took = after
			}
			if idle := time.Since(since); idle >= wait || idle >= settle && took > 0 {
				return s, took
			}
		}
	}
	whole := len(hello) - probeBytes
	if _, ok := send(whole, fullTTL); !ok {
		return p
	}
	var ttls []int
	for i := range pathTTLs {
		ttls = append(ttls, top-i*hopPaths)
	}
	if _, ok := send(1, ttls...); !ok {
		return p
	}
	before, took := answers(sentState{}, 0)
	n := before.acked - whole
	if n < 0 || n == 0 && before.late > 0 {
		return p
	}
	between := func(n int) hopPath {
		p := hopPath{open: true}
		if n > 0 {
			p.hop = ttls[n-1]
		}
		if n < pathTTLs {
			p.short = ttls[n]
		}
		return p
	}
	p = between(n)
	if before.late > 0 && runtime.GOOS != "windows" {
		// a byte after the missing one arrived, with a lower TTL: that one was lost by chance.
		// Windows also counts those that only overtook another
		p.short = 0
		return p
	}
	p.farther = n == 0
	first <- p
	if p.farther {
		return p
	}
	// Linux sends two packets for each one confirmed
	below, most, copies := p.hop-max(p.short, ttlNearest-1), 2*n+1, 1
	if most >= pathAgain {
		copies = hopCopies
	}
	if n == 1 || below*copies > most {
		return p
	}
	fine := []int{fullTTL}
	for i := range below * copies {
		fine = append(fine, p.hop-1-i/copies)
	}
	// was the missing one lost only by chance? Then more answers come than those above it can give
	for p.short > 0 && len(fine) <= min(most, pathAgain) {
		fine = append(fine, p.short)
	}
	if s, ok := send(1, fine...); !ok || s.resent != before.resent {
		// a byte sent again meanwhile had a TTL that was not its own
		return p
	}
	after, _ := answers(before, took)
	inOrder, late := after.acked-before.acked, after.late-before.late
	got, sure := inOrder, late == 0
	if p.short > 0 {
		if inOrder > 0 {
			// a late answer to the first ones
			return between(min(n+inOrder, pathTTLs))
		}
		got, sure = late, true
	}
	// one is the byte that surely arrives
	if got--; got >= 0 && ctx.Err() == nil {
		reached := min((got+copies-1)/copies, below)
		if p.hop -= reached; reached < below || p.hop < ttlNearest {
			p.exact = sure
		} else {
			p.short = 0
		}
	}
	return p
}

// sentState is what the system knows of the bytes a probe wrote: how many left, how many the
// server confirmed in order, how many packets after a missing one, and how much was sent again.
type sentState struct{ sent, acked, late, resent int }

// searchHop finds the lowest TTL that completes, with single SYNs. hop is one that does, 0 when
// none is known: then a coarse round finds one, or another for a far server. round gives the
// lowest TTL of its list that connected, 0 when none did. One probe lost never gives a decoy that
// reaches the server.
func searchHop(hop int, round func(ttls []int) int) int {
	for _, ttls := range [][]int{hopCoarse, hopFar} {
		if hop == 0 {
			hop = round(ttls)
		}
	}
	for hop >= ttlNearest {
		// the coarse ones go out again: they connect if hop is too high or a probe was lost
		var ttls []int
		below := max(hop-5, ttlNearest-1)
		for _, ttl := range slices.Concat(hopCoarse, hopFar) {
			if ttl < below {
				ttls = append(ttls, ttl)
			}
		}
		for ttl := below; ttl <= hop; ttl++ {
			ttls = append(ttls, ttl)
		}
		switch found := round(ttls); {
		case found == 0:
			// not even hop came back, so this round is lost: the decoy takes below
			return below + ttlMargin
		case found > below+1 || below < ttlNearest:
			// two below it did not come back
			return found
		default:
			hop = found
		}
	}
	return hop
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
