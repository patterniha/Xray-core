//go:build linux

package decoy

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

// decoyVerdictWait: a server that sent nothing this long after the decoy counts as failed.
var decoyVerdictWait = 3 * time.Second

const (
	decoyQueueWait = time.Second
	decoyPoll      = time.Millisecond
	decoyAckWait   = 5 * time.Second
	decoySettle    = 5 * time.Millisecond
	hopMost        = 32
	// per-flow load balancing gives one server several path lengths (LTE: 14..17 while
	// ICMP says 17): two flows per TTL find the short path more often, and the decoy must
	// stay below it
	hopTries  = 2
	hopWait   = 2500 * time.Millisecond
	hopSettle = 250 * time.Millisecond
)

var ipOptionNops = []byte{1, 1, 1, 1}

var md5Key = []byte("xray")

type decoyConn struct {
	net.Conn
	opt  *decoyOption
	ipv6 bool
	ctx  context.Context
	// started: the first Write was taken
	started atomic.Bool
	// used is the TTL of the decoy (0: another drop), end its last byte in the stream,
	// sent the time it went out; set before the watcher starts and before sid
	used, end int
	sent      time.Time
	key       string
	// sid is the decoy ClientHello's session ID while the server's answer is unchecked;
	// atomic because a proxy may Read on another goroutine than it Writes
	sid      atomic.Pointer[[]byte]
	reported atomic.Bool
	// closing is the TCP_INFO Close read last: the fd tells nothing once it is closed, and a
	// client whose handshake the decoy broke closes within a few ms of the server's answer
	closing atomic.Pointer[unix.TCPInfo]
}

func newDecoyConn(conn net.Conn, opt *decoyOption) (net.Conn, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return nil, errors.New("finalmask decoy must be the last tcp mask, on the TCP connection itself")
	}
	if raw, err := sc.SyscallConn(); err == nil {
		fastOpen, protocol := 0, 0
		_ = raw.Control(func(fd uintptr) {
			fastOpen, _ = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT)
			protocol, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PROTOCOL)
		})
		if fastOpen != 0 {
			return nil, errors.New("finalmask decoy can't be combined with tcpFastOpen")
		}
		// an MPTCP socket takes no IP_TTL, IP_OPTIONS or TCP_MD5SIG
		if protocol == unix.IPPROTO_MPTCP {
			return nil, errors.New("finalmask decoy can't be combined with tcpMptcp")
		}
	}
	c := &decoyConn{Conn: conn, opt: opt, ipv6: isIPv6(conn.RemoteAddr()), ctx: context.Background()}
	if opt.mode == dropAuto {
		c.key = ttlKey(conn.LocalAddr(), conn.RemoteAddr())
		// measure while the caller sets up TLS
		go c.autoTTL()
	}
	return c, nil
}

func (c *decoyConn) autoTTL() int {
	return ttls.decoyTTL(c.key, func() int {
		hop := 0
		addr, _ := c.RemoteAddr().(*net.TCPAddr)
		if raw, err := c.Conn.(syscall.Conn).SyscallConn(); err == nil && addr != nil {
			hop = measureHop(c.ctx, raw, addr, c.ipv6)
		}
		errors.LogInfo(c.ctx, "finalmask decoy: server hop ", hop, " for ", c.key)
		return hop
	})
}

func isIPv6(addr net.Addr) bool {
	a, ok := addr.(*net.TCPAddr)
	return ok && a.IP.To4() == nil
}

func (c *decoyConn) TcpMaskConn() {}

func (c *decoyConn) RawConn() net.Conn {
	return c.Conn
}

func (c *decoyConn) Splice() bool {
	return true
}

func (c *decoyConn) SyscallConn() (syscall.RawConn, error) {
	if sc, ok := c.Conn.(syscall.Conn); ok {
		return sc.SyscallConn()
	}
	return nil, errors.New("decoyConn: underlying connection is not a syscall.Conn")
}

func (c *decoyConn) Close() error {
	if sc, ok := c.Conn.(syscall.Conn); ok {
		// not on a second Close: the fd is closed then, and nil would wipe what the first read
		if raw, err := sc.SyscallConn(); err == nil {
			if info := tcpInfo(raw); info != nil {
				c.closing.Store(info)
			}
		}
	}
	return c.Conn.Close()
}

// info reads TCP_INFO, and once the connection is closed (gone) what Close read last.
func (c *decoyConn) info(raw syscall.RawConn) (info *unix.TCPInfo, gone bool) {
	if info = tcpInfo(raw); info != nil {
		return info, false
	}
	return c.closing.Load(), true
}

func (c *decoyConn) Write(p []byte) (int, error) {
	if !c.started.CompareAndSwap(false, true) {
		return c.Conn.Write(p)
	}
	plan, ok, err := buildDecoyPlan(p, c.opt)
	if err != nil {
		return 0, err
	}
	if !ok {
		errors.LogInfo(c.ctx, "finalmask decoy: the first write holds no TLS server name, sent unchanged")
		return c.Conn.Write(p)
	}
	sc, isSyscall := c.Conn.(syscall.Conn)
	if !isSyscall {
		return 0, errors.New("finalmask decoy: the connection has no socket")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, err
	}
	addr, _ := c.RemoteAddr().(*net.TCPAddr)
	drop := c.pickDrop()
	if !drop.usable(c.ipv6) {
		errors.LogWarning(c.ctx, "finalmask decoy: no way to drop the decoy is known for ", c.RemoteAddr(), ", sent unchanged")
		return c.Conn.Write(p)
	}
	start := tcpInfo(raw)
	sent := 0
	if len(plan.pre) > 0 {
		n, err := c.Conn.Write(plan.pre)
		sent += n
		if err != nil {
			return sent, err
		}
	}
	c.used, c.end, c.sent = drop.ttl, len(plan.pre)+len(plan.real), time.Now()
	if c.opt.mode == dropAuto && drop.kind == dropTTL {
		// set before the send: the server's answer can arrive before decoySend returns.
		// Not when the decoy carries the real session ID (methods sni and record).
		if sid := helloSessionID(plan.decoy); sid != nil && !bytes.Equal(sid, helloSessionID(p)) {
			c.sid.Store(&sid)
		}
	}
	if err := decoySend(raw, addr, plan.real, plan.decoy, drop, c.ipv6); err != nil {
		c.Conn.Close()
		return sent, err
	}
	sent += len(plan.real)
	if strings.Contains(plan.how, "(") {
		// a fallback: its decoy may show a random name and not the configured one
		errors.LogWarning(c.ctx, "finalmask decoy: fell back to ", plan.how, " for ", c.RemoteAddr(), ", decoy sent with ", drop)
	} else {
		errors.LogDebug(c.ctx, "finalmask decoy: ", plan.how, " decoy sent with ", drop)
	}
	go c.watchDecoy(raw, start, drop, len(plan.real))
	if len(plan.tail) > 0 {
		n, err := c.Conn.Write(plan.tail)
		sent += n
		if err != nil {
			// a re-framed plan sends more bytes than p holds
			return min(sent, len(p)), err
		}
	}
	return len(p), nil
}

// Read checks the server's first answer: a TLS 1.3 ServerHello echoes the session ID of the
// ClientHello it answers, so the decoy's ID means the decoy reached the server. The client
// then aborts the handshake before watchDecoy can see the decoy acked. Another ID than the
// real one proves nothing: a TLS 1.2 server picks its own.
func (c *decoyConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if sid := c.sid.Swap(nil); sid != nil {
			if bytes.Equal(helloSessionID(p[:n]), *sid) {
				errors.LogWarning(c.ctx, "finalmask decoy: ", c.RemoteAddr(), " answered the decoy ClientHello, its TTL is too high")
				c.reportReached(dropTTL)
			}
		}
	}
	return n, err
}

// reportReached tells the TTL cache, once per connection, that the decoy sent with kind got
// to the server: a TTL is lowered, IP options are not used on this path again.
func (c *decoyConn) reportReached(kind dropMode) {
	if !c.reported.CompareAndSwap(false, true) {
		return
	}
	switch kind {
	case dropTTL:
		ttls.reached(c.key, c.used)
	case dropOptions:
		ttls.optionsReached(c.key)
	}
}

func (c *decoyConn) pickDrop() decoyDrop {
	switch c.opt.mode {
	case dropTTL:
		return decoyDrop{kind: dropTTL, ttl: c.opt.ttl}
	case dropOptions:
		return decoyDrop{kind: dropOptions}
	case dropMD5:
		return decoyDrop{kind: dropMD5}
	}
	if ttl := c.autoTTL(); ttl > 0 {
		return decoyDrop{kind: dropTTL, ttl: ttl}
	}
	if c.opt.noopFallback && !c.ipv6 && ttls.optionsWork(c.key) {
		return decoyDrop{kind: dropOptions}
	}
	return decoyDrop{}
}

type outcome int

const (
	outcomeDropped outcome = iota
	outcomeReached
)

func (o outcome) String() string {
	return [...]string{"dropped before the server", "reached the server"}[o]
}

func classify(before, after *unix.TCPInfo) outcome {
	if after.Bytes_retrans == before.Bytes_retrans && after.Total_retrans == before.Total_retrans {
		return outcomeReached
	}
	return outcomeDropped
}

// watchDecoy waits until the server acked the stream up to c.end, the last decoy byte counted
// from before, and tells from the retransmit counters whether it acked the decoy itself.
// Bytes later in the stream may still be unacked then: a client whose handshake the decoy
// broke sends an alert and closes.
func (c *decoyConn) watchDecoy(raw syscall.RawConn, before *unix.TCPInfo, drop decoyDrop, n int) {
	if before == nil {
		return
	}
	last := before
	if c.opt.mode == dropAuto {
		defer func() { c.verdict(raw, before, last) }()
	}
	wait := 5 * time.Millisecond
	deadline := time.Now().Add(decoyAckWait)
	for time.Now().Before(deadline) {
		info, gone := c.info(raw)
		if info == nil {
			return
		}
		last = info
		if info.Bytes_acked-before.Bytes_acked >= uint64(c.end) {
			o := classify(before, info)
			if o == outcomeReached {
				errors.LogWarning(c.ctx, "finalmask decoy: the ", n, " byte decoy sent with ", drop, " reached ", c.RemoteAddr(), ", this connection carried the decoy")
				if c.opt.mode == dropAuto {
					c.reportReached(drop.kind)
				}
			} else {
				errors.LogDebug(c.ctx, "finalmask decoy: the decoy sent with ", drop, " to ", c.RemoteAddr(), ": ", o)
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

// verdict tells the TTL cache whether the connection lived after the decoy, starting from
// info, the last TCP_INFO seen: server data means the TTL worked; a reset, a close or
// decoyVerdictWait without any data means it failed (a middlebox may drop and not reset).
// Freedom splices the raw fd past decoyConn.Read, so only TCP_INFO can tell.
func (c *decoyConn) verdict(raw syscall.RawConn, before, info *unix.TCPInfo) {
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
				// the decoy reached the server: the margin already took it
				return
			}
			// our own close before any answer says nothing about the TTL, unless the server had
			// not even acked the ClientHello for a second: that is a silent drop
			if gone && got == 0 && info != nil && info.State == unix.BPF_TCP_ESTABLISHED &&
				(info.Bytes_acked-before.Bytes_acked >= uint64(c.end) || time.Since(c.sent) < time.Second) {
				return
			}
			errors.LogInfo(c.ctx, "finalmask decoy: ", c.RemoteAddr(), " sent no data after the decoy, closed: ", closed)
			ttls.failed(c.key, c.used)
			return
		}
		time.Sleep(wait)
		// short steps: an fd closed right after the server data reads as a failure
		wait = min(2*wait, 5*time.Millisecond)
		info, gone = c.info(raw)
	}
}

// hopSocketHook sees every probe socket before its connect; tests only.
var hopSocketHook func(fd int)

// probeFD lets the registered dialer controllers set up a probe socket as they do the real
// one: on Android that is where an embedder protects its sockets from the VPN.
type probeFD int

func (p probeFD) Control(f func(fd uintptr)) error { f(uintptr(p)); return nil }

func (p probeFD) Read(func(fd uintptr) bool) error {
	return errors.New("finalmask decoy: a hop probe is not read")
}

func (p probeFD) Write(func(fd uintptr) bool) error {
	return errors.New("finalmask decoy: a hop probe is not written")
}

// measureHop returns the server hop: the lowest TTL whose SYN to remote completes, 0 when
// none does in hopWait, -1 when the real socket is closed already. The probes copy the mark,
// the device and the local IP of the real socket, so they take its route, and never send data.
func measureHop(ctx context.Context, raw syscall.RawConn, remote *net.TCPAddr, ipv6 bool) int {
	var mark int
	var dev string
	var local unix.Sockaddr
	var err error
	if cerr := raw.Control(func(fd uintptr) {
		if mark, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK); err == nil {
			if dev, err = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE); err == nil {
				local, err = unix.Getsockname(int(fd))
			}
		}
	}); cerr != nil {
		return -1
	} else if err != nil {
		return 0
	}
	family, to := unix.AF_INET, unix.Sockaddr(&unix.SockaddrInet4{Port: remote.Port})
	switch sa := local.(type) {
	case *unix.SockaddrInet4:
		sa.Port = 0
		copy(to.(*unix.SockaddrInet4).Addr[:], remote.IP.To4())
	case *unix.SockaddrInet6:
		sa.Port = 0
		family, to = unix.AF_INET6, &unix.SockaddrInet6{Port: remote.Port}
		copy(to.(*unix.SockaddrInet6).Addr[:], remote.IP.To16())
	default:
		return 0
	}
	network := "tcp4"
	if family == unix.AF_INET6 {
		network = "tcp6"
	}
	internet.ControllersLock.Lock()
	controllers := slices.Clone(internet.Controllers)
	internet.ControllersLock.Unlock()
	level, opt := ttlSockopt(ipv6)
	fds := make([]int, 0, hopMost*hopTries)
	defer func() {
		for _, fd := range fds {
			// linger 0: a reset, so no probe stays half open at the server or in TIME_WAIT
			_ = unix.SetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1})
			unix.Close(fd)
		}
	}()
	for i := range hopMost * hopTries {
		ttl := i/hopTries + 1
		fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return 0
		}
		fds = append(fds, fd)
		for _, ctl := range controllers {
			if err = ctl(network, remote.String(), probeFD(fd)); err != nil {
				return 0
			}
		}
		// a controller may have marked it already, with a privilege this process lacks
		if got, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK); got != mark {
			if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, mark); err != nil {
				// a mark set by a privileged helper: an unmarked probe could take another route
				errors.LogWarning(ctx, "finalmask decoy: can't copy the socket mark ", mark, " to the hop probes (", err, "), the hop can't be measured: set a fixed ttl")
			}
		}
		if err == nil && dev != "" {
			err = unix.BindToDevice(fd, dev)
		}
		if err == nil {
			err = unix.Bind(fd, local)
		}
		if err == nil {
			err = unix.SetsockoptInt(fd, level, opt, ttl)
		}
		if err == nil && hopSocketHook != nil {
			hopSocketHook(fd)
		}
		if err == nil {
			err = unix.Connect(fd, to)
		}
		if err != nil && err != unix.EINPROGRESS {
			return 0
		}
	}
	return pollHop(fds)
}

// pollHop returns the lowest TTL (fds[i] has TTL i/hopTries+1) whose connect completed. After the
// first one it waits at most hopSettle for a lower one.
func pollHop(fds []int) int {
	polls := make([]unix.PollFd, len(fds))
	for i, fd := range fds {
		polls[i] = unix.PollFd{Fd: int32(fd), Events: unix.POLLOUT}
	}
	hop := 0
	deadline := time.Now().Add(hopWait)
	for {
		lower := polls
		if hop > 0 {
			lower = polls[:(hop-1)*hopTries]
		}
		left := time.Until(deadline)
		if left <= 0 || !slices.ContainsFunc(lower, func(p unix.PollFd) bool { return p.Fd >= 0 }) {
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
			if e, err := unix.GetsockoptInt(int(p.Fd), unix.SOL_SOCKET, unix.SO_ERROR); err == nil && e == 0 && (hop == 0 || i/hopTries+1 < hop) {
				if hop == 0 && time.Until(deadline) > hopSettle {
					deadline = time.Now().Add(hopSettle)
				}
				hop = i/hopTries + 1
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

func md5Sig(ip net.IP, key []byte) *unix.TCPMD5Sig {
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
	return s
}

func setMD5(fd int, ip net.IP, key []byte) error {
	return unix.SetsockoptTCPMD5Sig(fd, unix.IPPROTO_TCP, unix.TCP_MD5SIG, md5Sig(ip, key))
}

type socketState struct {
	ttl int
}

func (d decoyDrop) apply(fd int, ip net.IP, ipv6 bool) (socketState, error) {
	var st socketState
	switch d.kind {
	case dropTTL:
		level, opt := ttlSockopt(ipv6)
		ttl, err := unix.GetsockoptInt(fd, level, opt)
		if err != nil {
			return st, err
		}
		st.ttl = ttl
		return st, unix.SetsockoptInt(fd, level, opt, d.ttl)
	case dropOptions:
		if ipv6 {
			return st, errors.New("finalmask decoy: IP options can't drop an IPv6 packet")
		}
		return st, unix.SetsockoptString(fd, unix.IPPROTO_IP, unix.IP_OPTIONS, string(ipOptionNops))
	case dropMD5:
		if ip == nil {
			return st, errors.New("finalmask decoy: TCP MD5 needs the server address")
		}
		return st, setMD5(fd, ip, md5Key)
	}
	return st, errors.New("finalmask decoy: no way to drop the decoy is known for this server")
}

func (d decoyDrop) restore(fd int, ip net.IP, ipv6 bool, st socketState) error {
	switch d.kind {
	case dropTTL:
		level, opt := ttlSockopt(ipv6)
		return unix.SetsockoptInt(fd, level, opt, st.ttl)
	case dropOptions:
		return unix.SetsockoptString(fd, unix.IPPROTO_IP, unix.IP_OPTIONS, "")
	case dropMD5:
		return setMD5(fd, ip, nil)
	}
	return nil
}

func withDrop(raw syscall.RawConn, addr *net.TCPAddr, drop decoyDrop, ipv6 bool, send func() error) error {
	var ip net.IP
	if addr != nil {
		ip = addr.IP
	}
	waitUnsent(raw)
	var st socketState
	var ctlErr error
	if err := raw.Control(func(fd uintptr) { st, ctlErr = drop.apply(int(fd), ip, ipv6) }); err != nil {
		return err
	}
	if ctlErr != nil {
		return errors.New("finalmask decoy: failed to set up ", drop).Base(ctlErr)
	}
	// restored right after send returns: send has swapped the real bytes in, and a
	// retransmit or loss probe from here on must carry them with the normal TTL
	sendErr := send()
	var rerr error
	if err := raw.Control(func(fd uintptr) { rerr = drop.restore(int(fd), ip, ipv6, st) }); err != nil {
		rerr = err
	}
	if sendErr != nil {
		return sendErr
	}
	if rerr != nil {
		return errors.New("finalmask decoy: failed to restore the socket after ", drop).Base(rerr)
	}
	return nil
}

func decoySend(raw syscall.RawConn, addr *net.TCPAddr, real, decoy []byte, drop decoyDrop, ipv6 bool) error {
	if len(real) != len(decoy) || len(real) == 0 {
		return errors.New("finalmask decoy: internal error, the decoy and the real bytes differ in length")
	}
	buf, err := newDecoyBuffer(decoy)
	if err != nil {
		return err
	}
	defer buf.close()
	return withDrop(raw, addr, drop, ipv6, func() error {
		if err := buf.send(raw); err != nil {
			return err
		}
		if !waitSent(raw) {
			// still queued on this host: overwritten now, the real bytes would leave in the
			// decoy's packet, with its TTL
			return errors.New("finalmask decoy: the decoy was not sent within ", decoyQueueWait, ", connection closed")
		}
		copy(buf.mem, real)
		return nil
	})
}

// decoyBuffer holds the decoy in pages the queued skb keeps referencing: a memfd sent with
// sendfile, or, where memfd_create fails, shared anonymous memory spliced through a pipe.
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
			if err = unix.Ftruncate(fd, int64(len(decoy))); err == nil {
				b.mem, err = unix.Mmap(fd, 0, len(decoy), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
			}
			if err != nil {
				b.close()
				return nil, errors.New("finalmask decoy: memfd setup failed").Base(err)
			}
			copy(b.mem, decoy)
			return b, nil
		}
		decoyNoMemfd.Store(true)
		errors.LogInfo(context.Background(), "finalmask decoy: memfd_create failed (", err, "), using vmsplice")
	}
	mem, err := unix.Mmap(-1, 0, len(decoy), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_ANONYMOUS)
	if err != nil {
		return nil, errors.New("finalmask decoy: mmap failed").Base(err)
	}
	b.mem = mem
	if err := unix.Pipe2(b.pipe[:], unix.O_CLOEXEC); err != nil {
		b.close()
		return nil, errors.New("finalmask decoy: pipe failed").Base(err)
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

func sendFile(raw syscall.RawConn, in, n int) error {
	var off int64
	var serr error
	err := raw.Write(func(fd uintptr) bool {
		for off < int64(n) {
			_, e := unix.Sendfile(int(fd), in, &off, n-int(off))
			if e == unix.EAGAIN {
				return false
			}
			if e != nil {
				serr = e
				return true
			}
		}
		return true
	})
	if err != nil {
		return err
	}
	if serr != nil {
		return errors.New("finalmask decoy: sendfile failed").Base(serr)
	}
	return nil
}

func spliceDecoy(raw syscall.RawConn, pipe [2]int, mem []byte) error {
	iov := []unix.Iovec{{Base: unsafe.SliceData(mem)}}
	iov[0].SetLen(len(mem))
	queued, err := unix.Vmsplice(pipe[1], iov, 0)
	if err != nil {
		return errors.New("finalmask decoy: vmsplice failed").Base(err)
	}
	if queued != len(mem) {
		return errors.New("finalmask decoy: vmsplice queued ", queued, " of ", len(mem), " bytes")
	}
	left := len(mem)
	var serr error
	err = raw.Write(func(fd uintptr) bool {
		for left > 0 {
			n, e := unix.Splice(pipe[0], nil, int(fd), nil, left, unix.SPLICE_F_NONBLOCK)
			if e == unix.EAGAIN {
				return false
			}
			if e != nil {
				serr = e
				return true
			}
			left -= int(n)
		}
		return true
	})
	if err != nil {
		return err
	}
	if serr != nil {
		return errors.New("finalmask decoy: splice failed").Base(serr)
	}
	return nil
}

// waitSent returns once TCP sent everything queued and the driver freed every sent copy
// (SK_MEMINFO_WMEM_ALLOC back to 0). Virtual devices such as veth free it before the peer
// reads the pages, so a short settle follows. False: still queued after decoyQueueWait.
func waitSent(raw syscall.RawConn) bool {
	sent := waitUnsent(raw)
	deadline := time.Now().Add(decoyQueueWait)
	for wmemAlloc(raw) > 0 {
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(decoyPoll)
	}
	time.Sleep(decoySettle)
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

// waitUnsent returns once TCP has sent everything written. False: not within decoyQueueWait.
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
