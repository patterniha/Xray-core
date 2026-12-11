//go:build linux

package decoy

import (
	"context"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

const (
	decoyQueueWait    = time.Second
	decoyStampWait    = 200 * time.Millisecond
	decoyDMASettle    = 2 * time.Millisecond
	decoyPoll         = time.Millisecond
	decoyAckWait      = 5 * time.Second
	decoyDropLifetime = 10 * time.Minute
	decoyMostHops     = 40
	decoyHopsWait     = 2500 * time.Millisecond
	decoyHopsSettle   = 300 * time.Millisecond
	decoyTTLMargin    = 2
	decoyNearHops     = 2
	decoyStampFlags   = unix.SOF_TIMESTAMPING_TX_SOFTWARE | decoyStampQuiet
	decoyStampQuiet   = unix.SOF_TIMESTAMPING_SOFTWARE | unix.SOF_TIMESTAMPING_OPT_ID | unix.SOF_TIMESTAMPING_OPT_TSONLY
	decoyFailLifetime = time.Minute
)

var ipOptionNops = []byte{1, 1, 1, 1}

var decoyNoStamps atomic.Bool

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

func ttlSockopt(ipv6 bool) (level, opt int) {
	if ipv6 {
		return unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	return unix.IPPROTO_IP, unix.IP_TTL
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
	drop, key := c.resolveDrop()
	if !drop.usable(c.ipv6) {
		errors.LogWarning(c.ctx, "finalmask decoy: no way to drop the decoy is known for ", c.RemoteAddr(), ", sent unchanged")
		return c.Conn.Write(p)
	}
	if len(plan.pre) > 0 {
		if n, err := c.Conn.Write(plan.pre); err != nil {
			return n, err
		}
	}
	before, err := decoySend(raw, plan.real, plan.decoy, drop, c.ipv6)
	if err != nil {
		c.Conn.Close()
		return len(plan.pre), err
	}
	errors.LogDebug(c.ctx, "finalmask decoy: ", plan.how, " decoy sent with ", drop.String())
	go c.watchDecoy(raw, before, key)
	if len(plan.tail) > 0 {
		if _, err := c.Conn.Write(plan.tail); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (c *decoyConn) watchDecoy(raw syscall.RawConn, before *unix.TCPInfo, key string) {
	defer raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPING, 0)
		drainErrQueue(int(fd))
	})
	if before == nil {
		return
	}
	deadline := time.Now().Add(decoyAckWait)
	for time.Now().Before(deadline) {
		info := tcpInfo(raw)
		if info == nil {
			return
		}
		if info.Unacked == 0 && info.Notsent_bytes == 0 {
			if decoyReached(before, info) {
				errors.LogWarning(c.ctx, "finalmask decoy: the decoy reached ", c.RemoteAddr(), ", it was acked without a retransmission")
				if key != "" {
					decoyDrops.stepDown(key, c.ipv6)
				}
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func decoyReached(before, after *unix.TCPInfo) bool {
	return after.Total_retrans == before.Total_retrans && after.Bytes_retrans == before.Bytes_retrans
}

func (c *decoyConn) resolveDrop() (decoyDrop, string) {
	switch c.opt.drop {
	case decoyDropNoop:
		return decoyDrop{noop: true}, ""
	case decoyDropAuto:
		addr, ok := c.RemoteAddr().(*net.TCPAddr)
		if !ok {
			return decoyDrop{noop: !c.ipv6}, ""
		}
		return decoyDrops.get(c.ctx, addr, c.ipv6), addr.IP.String()
	default:
		return decoyDrop{ttl: c.opt.drop}, ""
	}
}

type decoyDrop struct {
	ttl  int
	noop bool
}

func (d decoyDrop) String() string {
	if d.noop {
		return "IP options"
	}
	return "TTL " + strconv.Itoa(d.ttl)
}

func (d decoyDrop) usable(ipv6 bool) bool {
	return d.ttl > 0 || d.noop && !ipv6
}

func (d decoyDrop) apply(fd int, ipv6 bool) error {
	if d.noop {
		if ipv6 {
			return errors.New("finalmask decoy: IP options can't drop an IPv6 packet, give a TTL")
		}
		return unix.SetsockoptString(fd, unix.IPPROTO_IP, unix.IP_OPTIONS, string(ipOptionNops))
	}
	if d.ttl < 1 {
		return errors.New("finalmask decoy: no way to drop the decoy is known for this server")
	}
	level, opt := ttlSockopt(ipv6)
	return unix.SetsockoptInt(fd, level, opt, d.ttl)
}

func (d decoyDrop) restore(fd int, ipv6 bool, defTTL int) error {
	if d.noop {
		return unix.SetsockoptString(fd, unix.IPPROTO_IP, unix.IP_OPTIONS, "")
	}
	level, opt := ttlSockopt(ipv6)
	return unix.SetsockoptInt(fd, level, opt, defTTL)
}

func decoySend(raw syscall.RawConn, real, decoy []byte, drop decoyDrop, ipv6 bool) (*unix.TCPInfo, error) {
	if len(real) != len(decoy) || len(real) == 0 {
		return nil, errors.New("finalmask decoy: internal error, the decoy and the real bytes differ in length")
	}
	buf, err := newDecoyBuffer(decoy)
	if err != nil {
		return nil, err
	}
	defer buf.close()

	waitUnsent(raw)
	var defTTL int
	var ctlErr error
	if err := raw.Control(func(fd uintptr) {
		level, opt := ttlSockopt(ipv6)
		if defTTL, ctlErr = unix.GetsockoptInt(int(fd), level, opt); ctlErr != nil {
			return
		}
		if ctlErr = drop.apply(int(fd), ipv6); ctlErr != nil {
			return
		}
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPING, decoyStampFlags)
	}); err != nil {
		return nil, err
	}
	if ctlErr != nil {
		return nil, ctlErr
	}
	restore := func() error {
		var rerr error
		if err := raw.Control(func(fd uintptr) {
			rerr = drop.restore(int(fd), ipv6, defTTL)
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPING, decoyStampQuiet)
			drainErrQueue(int(fd))
		}); err != nil {
			return err
		}
		return rerr
	}

	if err := buf.send(raw); err != nil {
		_ = restore()
		return nil, err
	}
	if decoyNoStamps.Load() || !waitStamp(raw) {
		decoyNoStamps.Store(true)
		waitUnsent(raw)
	}
	time.Sleep(decoyDMASettle)
	before := tcpInfo(raw)
	copy(buf.mem, real)
	if err := restore(); err != nil {
		return nil, errors.New("finalmask decoy: failed to restore the socket after the decoy").Base(err)
	}
	return before, nil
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

// waitStamp waits for the software TX timestamp: the decoy reached the driver.
func waitStamp(raw syscall.RawConn) bool {
	deadline := time.Now().Add(decoyStampWait)
	buf, oob := make([]byte, 64), make([]byte, 512)
	for time.Now().Before(deadline) {
		stamped := false
		_ = raw.Control(func(fd uintptr) {
			for {
				_, oobn, _, _, err := unix.Recvmsg(int(fd), buf, oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
				if err != nil {
					return
				}
				if isSendStamp(oob[:oobn]) {
					stamped = true
				}
			}
		})
		if stamped {
			return true
		}
		time.Sleep(decoyPoll)
	}
	return false
}

func isSendStamp(oob []byte) bool {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return false
	}
	for _, m := range msgs {
		recverr := m.Header.Level == unix.SOL_IP && m.Header.Type == unix.IP_RECVERR ||
			m.Header.Level == unix.SOL_IPV6 && m.Header.Type == unix.IPV6_RECVERR
		if recverr && len(m.Data) >= 12 && m.Data[4] == unix.SO_EE_ORIGIN_TIMESTAMPING && *(*uint32)(unsafe.Pointer(&m.Data[8])) == unix.SCM_TSTAMP_SND {
			return true
		}
	}
	return false
}

func drainErrQueue(fd int) {
	buf, oob := make([]byte, 64), make([]byte, 512)
	for {
		if _, _, _, _, err := unix.Recvmsg(fd, buf, oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT); err != nil {
			return
		}
	}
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

type decoyDropCache struct {
	mu      sync.Mutex
	entries map[string]decoyDropEntry
}

type decoyDropEntry struct {
	drop    decoyDrop
	expires time.Time
	ready   chan struct{}
}

var decoyDrops = &decoyDropCache{entries: map[string]decoyDropEntry{}}

func (s *decoyDropCache) get(ctx context.Context, addr *net.TCPAddr, ipv6 bool) decoyDrop {
	key := addr.IP.String()
	s.mu.Lock()
	now := time.Now()
	for k, old := range s.entries {
		if now.After(old.expires) {
			delete(s.entries, k)
		}
	}
	e, ok := s.entries[key]
	if ok && time.Now().Before(e.expires) {
		s.mu.Unlock()
		<-e.ready
		s.mu.Lock()
		drop := s.entries[key].drop
		s.mu.Unlock()
		return drop
	}
	ready := make(chan struct{})
	s.entries[key] = decoyDropEntry{expires: time.Now().Add(decoyDropLifetime), ready: ready}
	s.mu.Unlock()

	hops := measureHops(addr, ipv6)
	drop := dropForHops(hops, ipv6)
	errors.LogInfo(ctx, "finalmask decoy: ", key, " is ", hops, " hops away (0: unknown), decoy sent with ", drop.String())
	lifetime := decoyDropLifetime
	if hops == 0 {
		lifetime = decoyFailLifetime
	}
	s.mu.Lock()
	s.entries[key] = decoyDropEntry{drop: drop, expires: time.Now().Add(lifetime), ready: ready}
	s.mu.Unlock()
	close(ready)
	return drop
}

func (s *decoyDropCache) stepDown(key string, ipv6 bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[key]
	if !ok {
		return
	}
	switch {
	case e.drop.noop:
		e.drop = decoyDrop{}
	case e.drop.ttl > decoyTTLMargin:
		e.drop.ttl -= decoyTTLMargin
	default:
		e.drop = decoyDrop{noop: !ipv6}
	}
	s.entries[key] = e
}

func dropForHops(hops int, ipv6 bool) decoyDrop {
	if hops > decoyNearHops {
		return decoyDrop{ttl: hops - decoyTTLMargin}
	}
	return decoyDrop{noop: !ipv6}
}

// measureHops dials with every TTL up to decoyMostHops at once; the lowest that connects
// is the hop count, 0 if none does.
func measureHops(addr *net.TCPAddr, ipv6 bool) int {
	ctx, cancel := context.WithTimeout(context.Background(), decoyHopsWait)
	defer cancel()
	results := make(chan int, decoyMostHops)
	var settle sync.Once
	var wg sync.WaitGroup
	for ttl := 1; ttl <= decoyMostHops; ttl++ {
		wg.Add(1)
		go func(ttl int) {
			defer wg.Done()
			d := net.Dialer{Control: func(network, address string, c syscall.RawConn) error {
				for _, ctl := range internet.Controllers {
					if err := ctl(network, address, c); err != nil {
						return err
					}
				}
				var serr error
				if err := c.Control(func(fd uintptr) {
					level, opt := ttlSockopt(ipv6)
					serr = unix.SetsockoptInt(int(fd), level, opt, ttl)
				}); err != nil {
					return err
				}
				return serr
			}}
			conn, err := d.DialContext(ctx, "tcp", addr.String())
			if err == nil {
				conn.Close()
				results <- ttl
				settle.Do(func() { time.AfterFunc(decoyHopsSettle, cancel) })
			}
		}(ttl)
	}
	wg.Wait()
	close(results)
	hops := 0
	for ttl := range results {
		if hops == 0 || ttl < hops {
			hops = ttl
		}
	}
	return hops
}
