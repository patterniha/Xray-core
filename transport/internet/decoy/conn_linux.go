//go:build linux

package decoy

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

var decoyVerdictWait = 3 * time.Second

var ttls = newTTLCache()

const (
	decoyQueueWait  = time.Second
	decoyPoll       = time.Millisecond
	decoyAckWait    = 5 * time.Second
	decoySettle     = 5 * time.Millisecond
	decoySettleMost = 500 * time.Millisecond
	hopLast         = 30
	hopFineTries    = 2
	hopWait         = 2500 * time.Millisecond
	hopGrace        = 20 * time.Millisecond
)

var hopCoarse = []int{4, 6, 12, 20, 24}

var ipOptionNops = []byte{1, 1, 1, 1}

var md5Key = []byte("xray")

var drops = [dropKinds]struct {
	usable func(ipv6 bool) bool
	set    func(fd int, d decoyDrop, ip net.IP, ipv6 bool) (undo func(fd int) error, err error)
}{
	dropTTL: {
		usable: func(bool) bool { return true },
		set: func(fd int, d decoyDrop, _ net.IP, ipv6 bool) (func(int) error, error) {
			level, opt := ttlSockopt(ipv6)
			old, err := unix.GetsockoptInt(fd, level, opt)
			if err == nil {
				err = unix.SetsockoptInt(fd, level, opt, d.ttl)
			}
			return func(fd int) error { return unix.SetsockoptInt(fd, level, opt, old) }, err
		},
	},
	dropOptions: {
		usable: func(ipv6 bool) bool { return !ipv6 },
		set: func(fd int, _ decoyDrop, _ net.IP, _ bool) (func(int) error, error) {
			err := unix.SetsockoptString(fd, unix.IPPROTO_IP, unix.IP_OPTIONS, string(ipOptionNops))
			return func(fd int) error { return unix.SetsockoptString(fd, unix.IPPROTO_IP, unix.IP_OPTIONS, "") }, err
		},
	},
	dropMD5: {
		usable: func(bool) bool { return md5Supported() },
		set: func(fd int, _ decoyDrop, ip net.IP, _ bool) (func(int) error, error) {
			err := setMD5(fd, ip, md5Key)
			return func(fd int) error { return setMD5(fd, ip, nil) }, err
		},
	},
}

func (d decoyDrop) usable(ipv6 bool) bool { return drops[d.kind].usable(ipv6) }

type decoyConn struct {
	net.Conn
	raw         syscall.RawConn
	addr        *net.TCPAddr
	ipv6        bool
	opt         *decoyOption
	ctx         context.Context
	controllers []Controller
	key         string
	phase       atomic.Int32
	drop        decoyDrop
	end         int
	sent        time.Time
	// atomic: a proxy may Read on another goroutine than it Writes
	sid      atomic.Pointer[[]byte]
	reported atomic.Bool
	closing  atomic.Pointer[unix.TCPInfo]
}

func newDecoyConn(ctx context.Context, conn net.Conn, opt *decoyOption, controllers []Controller) (net.Conn, error) {
	sc, ok := conn.(syscall.Conn)
	addr, isTCP := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || !isTCP {
		return nil, errors.New("Decoy222 needs the TCP connection itself")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return nil, err
	}
	fastOpen, protocol := 0, 0
	_ = raw.Control(func(fd uintptr) {
		fastOpen, _ = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT)
		protocol, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PROTOCOL)
	})
	if fastOpen != 0 {
		return nil, errors.New("Decoy222 can't be combined with tcpFastOpen")
	}
	// an MPTCP socket takes no IP_TTL, IP_OPTIONS or TCP_MD5SIG
	if protocol == unix.IPPROTO_MPTCP {
		return nil, errors.New("Decoy222 can't be combined with tcpMptcp")
	}
	c := &decoyConn{Conn: conn, raw: raw, addr: addr, ipv6: addr.IP.To4() == nil, opt: opt, ctx: ctx, controllers: controllers}
	if opt.drop.kind == dropAuto {
		c.key = ttlKey(conn.LocalAddr(), addr)
	}
	go warnForeignAddress(ctx, opt.decoy, addr.IP)
	return c, nil
}

func (c *decoyConn) TcpMaskConn() {}

func (c *decoyConn) SetDecoyHello(hello func(name string, below int) []byte) { c.opt.hello = hello }

func (c *decoyConn) RawConn() net.Conn { return c.Conn }

func (c *decoyConn) Splice() bool { return true }

func (c *decoyConn) SyscallConn() (syscall.RawConn, error) { return c.raw, nil }

func (c *decoyConn) Close() error {
	// a closed fd tells nothing, and a second Close reads nil: keep what the first read
	if info := tcpInfo(c.raw); info != nil {
		c.closing.Store(info)
	}
	return c.Conn.Close()
}

func (c *decoyConn) info() (info *unix.TCPInfo, gone bool) {
	if info = tcpInfo(c.raw); info != nil {
		return info, false
	}
	return c.closing.Load(), true
}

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
		return 0, errors.New("Decoy222 strict: closed the connection to ", c.addr, ", ", why)
	}
	Count("unchanged")
	errors.LogWarning(c.ctx, "Decoy222: sent unchanged to ", c.addr, ", ", why)
	return c.Conn.Write(p)
}

func (c *decoyConn) spoof(p []byte, skip int, first bool) (int, error) {
	plan, ok := buildDecoyPlan(p[skip:], c.opt)
	if !ok {
		return c.unchanged(p, plan.why)
	}
	if plan.why != "" && c.opt.strict {
		return c.unchanged(p, "the decoy would fall back to "+plan.how+": "+plan.why)
	}
	drop, ok := c.pickDrop()
	if !ok {
		return c.unchanged(p, "no way to drop the decoy is known")
	}
	plan.pre = append(p[:skip:skip], plan.pre...)
	before := tcpInfo(c.raw)
	sent := 0
	if len(plan.pre) > 0 {
		n, err := c.Conn.Write(plan.pre)
		sent += n
		if err != nil {
			return sent, err
		}
	}
	if first {
		// set before the send: the answer can arrive before decoySend returns
		c.drop, c.end, c.sent = drop, len(plan.pre)+len(plan.real), time.Now()
		if drop.kind == dropTTL {
			if sid := helloSessionID(plan.decoy); sid != nil && !bytes.Equal(sid, helloSessionID(p)) {
				c.sid.Store(&sid)
			}
		}
	}
	if queued, err := decoySend(c.raw, c.addr.IP, plan.real, plan.decoy, drop, c.ipv6); err != nil {
		if !queued {
			n, err := c.unchanged(p[sent:], "the decoy could not be sent: "+err.Error())
			return sent + n, err
		}
		errors.LogWarning(c.ctx, "Decoy222: closed the connection to ", c.addr, ": ", err)
		c.Conn.Close()
		return sent, err
	}
	sent += len(plan.real)
	if first {
		Count("sent")
		go c.watchDecoy(before)
	}
	if plan.why != "" {
		errors.LogWarning(c.ctx, "Decoy222: ", plan.how, " decoy sent to ", c.addr, " with ", drop, ", ", plan.why)
	} else {
		errors.LogInfo(c.ctx, "Decoy222: ", plan.how, " decoy sent to ", c.addr, " with ", drop)
	}
	if len(plan.tail) > 0 {
		n, err := c.Conn.Write(plan.tail)
		if err != nil {
			return min(sent+n, len(p)), err
		}
	}
	return len(p), nil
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

func (c *decoyConn) reportReached() {
	if !c.reported.CompareAndSwap(false, true) {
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
		return c.opt.drop, c.opt.drop.usable(c.ipv6)
	}
	if ttl := c.autoTTL(); ttl > 0 {
		return decoyDrop{kind: dropTTL, ttl: ttl}, true
	}
	for kind := dropTTL + 1; kind < dropKinds; kind++ {
		if d := (decoyDrop{kind: kind}); d.usable(c.ipv6) && ttls.works(c.key, kind) {
			return d, true
		}
	}
	return decoyDrop{}, false
}

func (c *decoyConn) autoTTL() int {
	return ttls.decoyTTL(c.key, func() int {
		hop := measureHop(c.ctx, c.raw, c.addr, c.ipv6, c.controllers)
		errors.LogDebug(c.ctx, "Decoy222: hop ", hop, " for ", c.addr)
		return hop
	})
}

var md5Supported = sync.OnceValue(func() bool {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	return setMD5(fd, net.IP{127, 0, 0, 1}, md5Key) == nil
})

// No retransmit by the time the stream is acked up to c.end means the server acked the
// decoy itself.
func (c *decoyConn) watchDecoy(before *unix.TCPInfo) {
	if before == nil {
		return
	}
	last := before
	if c.key != "" {
		defer func() { c.verdict(before, last) }()
	}
	wait := 5 * time.Millisecond
	for deadline := time.Now().Add(decoyAckWait); time.Now().Before(deadline); {
		info, gone := c.info()
		if info == nil {
			return
		}
		last = info
		if info.Bytes_acked-before.Bytes_acked >= uint64(c.end) {
			if info.Bytes_retrans == before.Bytes_retrans && info.Total_retrans == before.Total_retrans {
				c.reportReached()
			} else {
				errors.LogDebug(c.ctx, "Decoy222: the decoy sent with ", c.drop, " to ", c.addr, " was dropped before the server")
			}
			return
		}
		if gone || info.State == unix.BPF_TCP_CLOSE {
			return
		}
		time.Sleep(wait)
		wait = min(2*wait, 100*time.Millisecond)
	}
}

// verdict judges the TTL by TCP_INFO, not by Read: Freedom splices the raw fd past it. No
// data within decoyVerdictWait is a failure too, a middlebox may drop and not reset.
func (c *decoyConn) verdict(before, info *unix.TCPInfo) {
	wait := decoyPoll
	deadline := time.Now().Add(decoyVerdictWait)
	gone := false
	for {
		closed := gone || info == nil || info.State == unix.BPF_TCP_CLOSE || info.State == unix.BPF_TCP_CLOSE_WAIT
		var got uint64
		if info != nil {
			got = info.Bytes_received - before.Bytes_received
		}
		switch {
		// a FIN counts as one byte received, unless we closed first
		case got > 1 || got == 1 && (!closed || gone && info.State == unix.BPF_TCP_ESTABLISHED):
			ttls.worked(c.key)
			return
		case closed, !time.Now().Before(deadline):
			if c.reported.Load() {
				return
			}
			// our own close says nothing, unless the ClientHello stayed unacked for a second
			if gone && got == 0 && info != nil && info.State == unix.BPF_TCP_ESTABLISHED &&
				(info.Bytes_acked-before.Bytes_acked >= uint64(c.end) || time.Since(c.sent) < time.Second) {
				return
			}
			Count("noreply")
			errors.LogWarning(c.ctx, "Decoy222: no answer from ", c.addr, " after the decoy sent with ", c.drop)
			ttls.failed(c.key, c.drop.ttl)
			return
		}
		// short steps: an fd closed right after the server data reads as a failure
		time.Sleep(wait)
		wait = min(2*wait, 5*time.Millisecond)
		info, gone = c.info()
	}
}

var hopSocketHook func(fd int)

// probeFD lets the dialer controllers see a probe socket (Android: VPN protect).
type probeFD int

func (p probeFD) Control(f func(fd uintptr)) error { f(uintptr(p)); return nil }

func (p probeFD) Read(func(fd uintptr) bool) error { return errors.New("a hop probe is not read") }

func (p probeFD) Write(func(fd uintptr) bool) error { return errors.New("a hop probe is not written") }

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
	return measureHop(ctx, raw, addr, addr.IP.To4() == nil, nil)
}

type hopProbe struct {
	ctx         context.Context
	controllers []Controller
	family      int
	network     string
	local, to   unix.Sockaddr
	remote      string
	mark        int
	dev         string
	ipv6        bool
	wait        time.Duration
}

// measureHop returns the lowest TTL whose SYN completes, 0 when none does, -1 when the real
// socket is closed already. The probes copy its mark, device and local IP to take its route.
func measureHop(ctx context.Context, raw syscall.RawConn, remote *net.TCPAddr, ipv6 bool, controllers []Controller) int {
	h := &hopProbe{ctx: ctx, controllers: controllers, remote: remote.String(), ipv6: ipv6, wait: hopWait}
	var info *unix.TCPInfo
	var err error
	if cerr := raw.Control(func(fd uintptr) {
		info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if h.mark, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK); err == nil {
			if h.dev, err = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE); err == nil {
				h.local, err = unix.Getsockname(int(fd))
			}
		}
	}); cerr != nil {
		return -1
	} else if err != nil {
		return 0
	}
	switch sa := h.local.(type) {
	case *unix.SockaddrInet4:
		sa.Port = 0
		to := &unix.SockaddrInet4{Port: remote.Port}
		copy(to.Addr[:], remote.IP.To4())
		h.family, h.network, h.to = unix.AF_INET, "tcp4", to
	case *unix.SockaddrInet6:
		sa.Port = 0
		to := &unix.SockaddrInet6{Port: remote.Port}
		copy(to.Addr[:], remote.IP.To16())
		h.family, h.network, h.to = unix.AF_INET6, "tcp6", to
	default:
		return 0
	}
	// a probe completes one round trip after it left, and the handshake just measured that
	if info != nil && info.Rtt > 0 {
		h.wait = min(hopWait, 2*time.Duration(info.Rtt)*time.Microsecond+100*time.Millisecond)
	}
	hop, below := h.round(hopCoarse), 0
	if hop == 0 {
		hop, below = h.round([]int{hopLast}), hopCoarse[len(hopCoarse)-1]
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
	if lower := h.round(fine); lower > 0 {
		hop = lower
	}
	return hop
}

func (h *hopProbe) round(ttls []int) int {
	fds := make([]int, 0, len(ttls))
	defer func() {
		for _, fd := range fds {
			// linger 0: a reset, so no probe stays half open at the server or in TIME_WAIT
			_ = unix.SetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1})
			unix.Close(fd)
		}
	}()
	for _, ttl := range ttls {
		fd, err := unix.Socket(h.family, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return 0
		}
		fds = append(fds, fd)
		if err := h.connect(fd, ttl); err != nil && err != unix.EINPROGRESS {
			return 0
		}
	}
	return pollHop(fds, ttls, h.wait)
}

func (h *hopProbe) connect(fd, ttl int) error {
	for _, ctl := range h.controllers {
		if err := ctl(h.network, h.remote, probeFD(fd)); err != nil {
			return err
		}
	}
	// a controller may have marked it already, and setting a mark needs CAP_NET_ADMIN
	if got, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK); got != h.mark {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, h.mark); err != nil {
			errors.LogWarning(h.ctx, "Decoy222: can't copy the socket mark ", h.mark, " to the hop probes (", err, "), set a fixed ttl")
			return err
		}
	}
	if h.dev != "" {
		if err := unix.BindToDevice(fd, h.dev); err != nil {
			return err
		}
	}
	if err := unix.Bind(fd, h.local); err != nil {
		return err
	}
	level, opt := ttlSockopt(h.ipv6)
	if err := unix.SetsockoptInt(fd, level, opt, ttl); err != nil {
		return err
	}
	if hopSocketHook != nil {
		hopSocketHook(fd)
	}
	return unix.Connect(fd, h.to)
}

func pollHop(fds, ttls []int, wait time.Duration) int {
	polls := make([]unix.PollFd, len(fds))
	for i, fd := range fds {
		polls[i] = unix.PollFd{Fd: int32(fd), Events: unix.POLLOUT}
	}
	hop := 0
	start := time.Now()
	deadline := start.Add(wait)
	for {
		pending := false
		for i, p := range polls {
			pending = pending || p.Fd >= 0 && (hop == 0 || ttls[i] < hop)
		}
		left := time.Until(deadline)
		if left <= 0 || !pending {
			return hop
		}
		if _, err := unix.Poll(polls, int(left.Milliseconds())+1); err != nil && err != unix.EINTR {
			return hop
		}
		for i := range polls {
			p := &polls[i]
			if p.Fd < 0 || p.Revents == 0 {
				continue
			}
			if e, err := unix.GetsockoptInt(int(p.Fd), unix.SOL_SOCKET, unix.SO_ERROR); err == nil && e == 0 && (hop == 0 || ttls[i] < hop) {
				if grace := max(hopGrace, time.Since(start)/4); hop == 0 && time.Until(deadline) > grace {
					deadline = time.Now().Add(grace)
				}
				hop = ttls[i]
			}
			p.Fd = -1
		}
	}
}

func ttlSockopt(ipv6 bool) (level, opt int) {
	if ipv6 {
		return unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	return unix.IPPROTO_IP, unix.IP_TTL
}

func setMD5(fd int, ip net.IP, key []byte) error {
	s := &unix.TCPMD5Sig{Keylen: uint16(len(key))}
	copy(s.Key[:], key)
	a := (*[128]byte)(unsafe.Pointer(&s.Addr))
	if v4 := ip.To4(); v4 != nil {
		*(*uint16)(unsafe.Pointer(&a[0])) = unix.AF_INET
		copy(a[4:8], v4)
	} else {
		*(*uint16)(unsafe.Pointer(&a[0])) = unix.AF_INET6
		copy(a[8:24], ip.To16())
	}
	return unix.SetsockoptTCPMD5Sig(fd, unix.IPPROTO_TCP, unix.TCP_MD5SIG, s)
}

// decoySend sends decoy with drop applied, then overwrites the queued pages with real: the
// kernel's retransmission carries the real bytes. queued false means nothing was sent.
func decoySend(raw syscall.RawConn, ip net.IP, real, decoy []byte, drop decoyDrop, ipv6 bool) (queued bool, err error) {
	if len(real) != len(decoy) || len(real) == 0 {
		return false, fmt.Errorf("internal error, the decoy and the real bytes differ in length")
	}
	buf, err := newDecoyBuffer(decoy)
	if err != nil {
		return false, err
	}
	defer buf.close()
	// the decoy may still sit in a queue (a shaper) after the socket memory is freed
	settle := decoySettle
	if info := tcpInfo(raw); info != nil {
		settle = min(max(settle, time.Duration(info.Rtt+info.Rttvar)*time.Microsecond), decoySettleMost)
	}
	waitUnsent(raw)
	var undo func(int) error
	if cerr := raw.Control(func(fd uintptr) { undo, err = drops[drop.kind].set(int(fd), drop, ip, ipv6) }); cerr != nil {
		return false, cerr
	}
	if err != nil {
		return false, fmt.Errorf("failed to set %v: %w", drop, err)
	}
	err = buf.send(raw)
	if err == nil && !waitSent(raw, settle) {
		// still queued: overwritten now, the real bytes would leave with the decoy's TTL
		err = fmt.Errorf("the decoy was not sent within %v", decoyQueueWait)
	}
	if err == nil {
		copy(buf.mem, real)
	}
	// restore at once: a retransmit must carry the swapped-in real bytes with the normal TTL
	var rerr error
	if cerr := raw.Control(func(fd uintptr) { rerr = undo(int(fd)) }); cerr != nil {
		rerr = cerr
	}
	if err == nil && rerr != nil {
		err = fmt.Errorf("failed to restore the socket after %v: %w", drop, rerr)
	}
	return true, err
}

// decoyBuffer holds the decoy in pages the queued skb keeps referencing, so a write to
// them changes what a retransmission sends.
type decoyBuffer struct {
	mem   []byte
	memfd int
	pipe  [2]int
}

var (
	decoyNoMemfd     atomic.Bool
	decoyMemfdCreate = unix.MemfdCreate
)

func newDecoyBuffer(decoy []byte) (*decoyBuffer, error) {
	b := &decoyBuffer{memfd: -1, pipe: [2]int{-1, -1}}
	if !decoyNoMemfd.Load() {
		fd, err := decoyMemfdCreate("xray-decoy", unix.MFD_CLOEXEC)
		if err == nil {
			b.memfd = fd
		} else {
			decoyNoMemfd.Store(true)
			errors.LogInfo(context.Background(), "Decoy222: memfd_create failed (", err, "), using vmsplice")
		}
	}
	var err error
	const rw = unix.PROT_READ | unix.PROT_WRITE
	if b.memfd >= 0 {
		if err = unix.Ftruncate(b.memfd, int64(len(decoy))); err == nil {
			b.mem, err = unix.Mmap(b.memfd, 0, len(decoy), rw, unix.MAP_SHARED)
		}
	} else if b.mem, err = unix.Mmap(-1, 0, len(decoy), rw, unix.MAP_SHARED|unix.MAP_ANONYMOUS); err == nil {
		err = unix.Pipe2(b.pipe[:], unix.O_CLOEXEC)
	}
	if err != nil {
		b.close()
		return nil, fmt.Errorf("decoy buffer: %w", err)
	}
	copy(b.mem, decoy)
	return b, nil
}

func (b *decoyBuffer) send(raw syscall.RawConn) error {
	if b.memfd >= 0 {
		return sendFile(raw, b.memfd, len(b.mem))
	}
	return spliceDecoy(raw, b.pipe, b.mem)
}

func (b *decoyBuffer) close() {
	if b.mem != nil {
		_ = unix.Munmap(b.mem)
	}
	for _, fd := range []int{b.memfd, b.pipe[0], b.pipe[1]} {
		if fd >= 0 {
			unix.Close(fd)
		}
	}
}

func writeAll(raw syscall.RawConn, what string, step func(fd int) (done bool, err error)) error {
	var serr error
	err := raw.Write(func(fd uintptr) bool {
		for {
			done, e := step(int(fd))
			if e == unix.EAGAIN {
				return false
			}
			if e != nil || done {
				serr = e
				return true
			}
		}
	})
	if err != nil {
		return err
	}
	if serr != nil {
		return fmt.Errorf("%s failed: %w", what, serr)
	}
	return nil
}

func sendFile(raw syscall.RawConn, in, n int) error {
	var off int64
	return writeAll(raw, "sendfile", func(fd int) (bool, error) {
		if off >= int64(n) {
			return true, nil
		}
		_, err := unix.Sendfile(fd, in, &off, n-int(off))
		return false, err
	})
}

func spliceDecoy(raw syscall.RawConn, pipe [2]int, mem []byte) error {
	iov := []unix.Iovec{{Base: unsafe.SliceData(mem)}}
	iov[0].SetLen(len(mem))
	queued, err := unix.Vmsplice(pipe[1], iov, 0)
	if err != nil {
		return fmt.Errorf("vmsplice failed: %w", err)
	}
	if queued != len(mem) {
		return fmt.Errorf("vmsplice queued %d of %d bytes", queued, len(mem))
	}
	left := len(mem)
	return writeAll(raw, "splice", func(fd int) (bool, error) {
		if left <= 0 {
			return true, nil
		}
		n, err := unix.Splice(pipe[0], nil, fd, nil, left, unix.SPLICE_F_NONBLOCK)
		if err == nil {
			left -= int(n)
		}
		return false, err
	})
}

// veth frees the socket memory before the peer reads the pages, so settle follows.
func waitSent(raw syscall.RawConn, settle time.Duration) bool {
	sent := waitUnsent(raw)
	deadline := time.Now().Add(decoyQueueWait)
	for wmemAlloc(raw) > 0 {
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(decoyPoll)
	}
	time.Sleep(settle)
	return sent
}

func wmemAlloc(raw syscall.RawConn) int {
	var m [unix.SK_MEMINFO_VARS]uint32
	size := uint32(unsafe.Sizeof(m))
	v := -1
	_ = raw.Control(func(fd uintptr) {
		_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_SOCKET, unix.SO_MEMINFO, uintptr(unsafe.Pointer(&m[0])), uintptr(unsafe.Pointer(&size)), 0)
		if e == 0 {
			v = int(m[unix.SK_MEMINFO_WMEM_ALLOC])
		}
	})
	return v
}

func waitUnsent(raw syscall.RawConn) bool {
	deadline := time.Now().Add(decoyQueueWait)
	for time.Now().Before(deadline) {
		unsent := 0
		var err error
		if cerr := raw.Control(func(fd uintptr) { unsent, err = unix.IoctlGetInt(int(fd), unix.SIOCOUTQNSD) }); cerr != nil || err != nil || unsent == 0 {
			return true
		}
		time.Sleep(decoyPoll)
	}
	return false
}

func tcpInfo(raw syscall.RawConn) *unix.TCPInfo {
	var info *unix.TCPInfo
	_ = raw.Control(func(fd uintptr) { info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) })
	return info
}
