//go:build linux

package decoy

import (
	"context"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

const (
	decoyQueueWait  = time.Second
	decoyPoll       = time.Millisecond
	decoyAckWait    = 5 * time.Second
	decoyProbeFloor = 50 * time.Millisecond
	decoySettle     = 5 * time.Millisecond
)

var ipOptionNops = []byte{1, 1, 1, 1}

var md5Key = []byte("xray")

type decoyConn struct {
	net.Conn
	opt   *decoyOption
	ipv6  bool
	ctx   context.Context
	first bool
}

func newDecoyConn(conn net.Conn, opt *decoyOption) (net.Conn, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return nil, errors.New("finalmask decoy must be the last tcp mask, on the TCP connection itself")
	}
	if raw, err := sc.SyscallConn(); err == nil {
		fastOpen := 0
		_ = raw.Control(func(fd uintptr) {
			fastOpen, _ = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT)
		})
		if fastOpen != 0 {
			return nil, errors.New("finalmask decoy can't be combined with tcpFastOpen")
		}
	}
	return &decoyConn{Conn: conn, opt: opt, ipv6: isIPv6(conn.RemoteAddr()), ctx: context.Background(), first: true}, nil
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

func (c *decoyConn) Write(p []byte) (int, error) {
	if !c.first {
		return c.Conn.Write(p)
	}
	c.first = false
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
	start := tcpInfo(raw)
	sent := 0
	probe := 0
	var probed probeResult
	if c.opt.mode == dropAuto && addr != nil {
		probe = hops.probeTTL(addr.IP.String())
	}
	if probe > 0 {
		var b []byte
		if b, plan, ok = plan.splitFirst(); ok {
			probed = probeSend(raw, c.Conn, b, probe, c.ipv6)
			if probed == probeFailed {
				c.Conn.Close()
				return 0, errors.New("finalmask decoy: the hop probe failed")
			}
			sent = len(b)
			hops.learn(addr.IP.String(), probe, probed == probeReached)
			errors.LogInfo(c.ctx, "finalmask decoy: probe with TTL ", probe, " to ", c.RemoteAddr(), probed)
		}
	}
	drop := c.pickDrop(addr)
	if !drop.usable(c.ipv6) {
		errors.LogWarning(c.ctx, "finalmask decoy: no way to drop the decoy is known for ", c.RemoteAddr(), ", sent unchanged")
		n, err := c.Conn.Write(p[sent:])
		return sent + n, err
	}
	if len(plan.pre) > 0 {
		n, err := c.Conn.Write(plan.pre)
		sent += n
		if err != nil {
			return sent, err
		}
	}
	if err := decoySend(raw, addr, plan.real, plan.decoy, drop, c.ipv6); err != nil {
		c.Conn.Close()
		return sent, err
	}
	sent += len(plan.real)
	errors.LogDebug(c.ctx, "finalmask decoy: ", plan.how, " decoy sent with ", drop)
	go c.watchDecoy(raw, start, drop, addr, len(plan.real), probed == probeDied)
	if len(plan.tail) > 0 {
		n, err := c.Conn.Write(plan.tail)
		sent += n
		if err != nil {
			return sent, err
		}
	}
	return len(p), nil
}

func (c *decoyConn) pickDrop(addr *net.TCPAddr) decoyDrop {
	switch c.opt.mode {
	case dropTTL:
		return decoyDrop{kind: dropTTL, ttl: c.opt.ttl}
	case dropOptions:
		return decoyDrop{kind: dropOptions}
	case dropMD5:
		return decoyDrop{kind: dropMD5}
	}
	if addr == nil {
		return decoyDrop{}
	}
	return hops.drop(addr.IP.String(), c.ipv6, md5Works())
}

type outcome int

const (
	outcomeUnknown outcome = iota
	outcomeDropped
	outcomeReached
)

func (o outcome) String() string {
	return [...]string{"unknown", "dropped before the server", "reached the server"}[o]
}

func classify(before, after *unix.TCPInfo, probeDied bool) outcome {
	bytes := after.Bytes_retrans - before.Bytes_retrans
	segs := after.Total_retrans - before.Total_retrans
	if probeDied {
		switch {
		case bytes > 1:
			return outcomeDropped
		case bytes == 1:
			return outcomeReached
		}
		return outcomeUnknown
	}
	if bytes == 0 && segs == 0 {
		return outcomeReached
	}
	return outcomeDropped
}

func (c *decoyConn) watchDecoy(raw syscall.RawConn, before *unix.TCPInfo, drop decoyDrop, addr *net.TCPAddr, n int, probeDied bool) {
	if before == nil {
		return
	}
	wait := 5 * time.Millisecond
	deadline := time.Now().Add(decoyAckWait)
	for time.Now().Before(deadline) {
		info := tcpInfo(raw)
		if info == nil {
			return
		}
		if info.Unacked == 0 && info.Notsent_bytes == 0 {
			o := classify(before, info, probeDied)
			if o == outcomeReached {
				errors.LogWarning(c.ctx, "finalmask decoy: the ", n, " byte decoy sent with ", drop, " reached ", c.RemoteAddr(), ", this connection carried the decoy")
				if c.opt.mode == dropAuto && addr != nil {
					hops.reached(addr.IP.String(), drop)
				}
			} else {
				errors.LogDebug(c.ctx, "finalmask decoy: the decoy sent with ", drop, " to ", c.RemoteAddr(), ": ", o)
			}
			return
		}
		time.Sleep(wait)
		wait = min(2*wait, 100*time.Millisecond)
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

var md5State atomic.Int32

func md5Works() bool {
	if s := md5State.Load(); s != 0 {
		return s > 0
	}
	ok := false
	if fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0); err == nil {
		ok = setMD5(fd, net.IP{127, 0, 0, 1}, md5Key) == nil
		unix.Close(fd)
	}
	if ok {
		md5State.Store(1)
	} else {
		md5State.Store(-1)
	}
	return ok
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
	sendErr := send()
	if sendErr == nil {
		waitSent(raw)
	}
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
		waitSent(raw)
		copy(buf.mem, real)
		return nil
	})
}

type probeResult int

const (
	probeNone probeResult = iota
	probeReached
	probeDied
	probeFailed
)

func (r probeResult) String() string {
	return [...]string{"", " reached the server", " died on the way", " failed"}[r]
}

func probeSend(raw syscall.RawConn, conn net.Conn, b []byte, ttl int, ipv6 bool) probeResult {
	err := withDrop(raw, nil, decoyDrop{kind: dropTTL, ttl: ttl}, ipv6, func() error {
		_, err := conn.Write(b)
		return err
	})
	if err != nil {
		return probeFailed
	}
	wait := decoyProbeFloor
	if info := tcpInfo(raw); info != nil {
		wait += 2 * time.Duration(info.Rtt) * time.Microsecond
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		info := tcpInfo(raw)
		if info == nil {
			return probeFailed
		}
		if info.Unacked == 0 {
			return probeReached
		}
		time.Sleep(decoyPoll)
	}
	return probeDied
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
// reads the pages, so a short settle follows.
func waitSent(raw syscall.RawConn) {
	waitUnsent(raw)
	deadline := time.Now().Add(decoyQueueWait)
	for wmemAlloc(raw) > 0 && time.Now().Before(deadline) {
		time.Sleep(decoyPoll)
	}
	time.Sleep(decoySettle)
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

func waitUnsent(raw syscall.RawConn) {
	deadline := time.Now().Add(decoyQueueWait)
	for time.Now().Before(deadline) {
		unsent := 0
		var err error
		if cerr := raw.Control(func(fd uintptr) { unsent, err = unix.IoctlGetInt(int(fd), unix.SIOCOUTQNSD) }); cerr != nil || err != nil || unsent == 0 {
			return
		}
		time.Sleep(decoyPoll)
	}
}

func tcpInfo(raw syscall.RawConn) *unix.TCPInfo {
	var info *unix.TCPInfo
	_ = raw.Control(func(fd uintptr) { info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) })
	return info
}
