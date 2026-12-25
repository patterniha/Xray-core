//go:build windows

package decoy

import (
	"bytes"
	"context"
	"fmt"
	gonet "net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/windows"
)

const (
	slotWait       = decoyAckWait + time.Second
	sioTCPInfo     = 0xD8000027
	ipOptions      = 1
	ipUserMTU      = 76
	tcpEstablished = 4
	// IP_USER_MTU takes 576 or more, the headers of an IPv4 packet are 40 of them
	shortestResend = 536
)

var (
	// a client Windows runs two TransmitFile calls at a time, system wide; a third waits
	// in the kernel, where the swap would overtake it
	slots      = make(chan struct{}, 2)
	slotWarned atomic.Int64
	fileSerial atomic.Uint64
	// this Windows did not go back to full packets after a short resend
	keepResend atomic.Bool
)

// tcpInfo is TCP_INFO_v0 from mstcpip.h, Windows 10 1703 and later.
type tcpInfo struct {
	State, Mss                                              uint32
	ConnMs                                                  uint64
	Timestamps                                              bool
	RttUs, MinRttUs, InFlight, Cwnd, SndWnd, RcvWnd, RcvBuf uint32
	BytesOut, BytesIn                                       uint64
	Reordered, BytesRetrans, FastRetrans, DupAcks, Timeouts uint32
	SynRetrans                                              uint8
}

// acked counts the bytes the server has confirmed.
func (i *tcpInfo) acked() uint64 {
	return i.BytesOut - uint64(i.BytesRetrans) - uint64(i.InFlight)
}

func handleInfo(h windows.Handle) *tcpInfo {
	var version, n uint32
	info := &tcpInfo{}
	if windows.WSAIoctl(h, sioTCPInfo, (*byte)(unsafe.Pointer(&version)), uint32(unsafe.Sizeof(version)), (*byte)(unsafe.Pointer(info)), uint32(unsafe.Sizeof(*info)), &n, nil, 0) != nil {
		return nil
	}
	// 3 s stands for nothing measured, as after a lost SYN: every wait would follow it
	if info.RttUs >= 3000000 {
		info.RttUs = 200000
	}
	return info
}

func connInfo(raw syscall.RawConn) (info *tcpInfo) {
	_ = raw.Control(func(fd uintptr) { info = handleInfo(windows.Handle(fd)) })
	return info
}

func (c *decoyConn) usable(d decoyDrop) bool {
	return d.kind == dropTTL || d.kind == dropOptions && !c.ipv6 || d.kind == dropMD5 && c.useDivert()
}

// useDivert: WinDivert when xray runs as administrator, unless transmitfile is set; then the
// driver is not even loaded
func (c *decoyConn) useDivert() bool { return !c.opt.transmitFile && divertReady() }

func setDrop(h windows.Handle, d decoyDrop, ipv6 bool) (undo func() error, err error) {
	if d.kind == dropOptions {
		err = windows.Setsockopt(h, windows.IPPROTO_IP, ipOptions, &ipOptionNops[0], int32(len(ipOptionNops)))
		return func() error { return windows.Setsockopt(h, windows.IPPROTO_IP, ipOptions, &ipOptionNops[0], 0) }, err
	}
	level, opt := ttlSockopt(ipv6)
	old, err := windows.GetsockoptInt(h, level, opt)
	if err == nil {
		err = windows.SetsockoptInt(h, level, opt, d.ttl)
	}
	return func() error { return windows.SetsockoptInt(h, level, opt, old) }, err
}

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
	before      *tcpInfo
	divert      bool
	resent      atomic.Bool
	sid         atomic.Pointer[[]byte]
	reported    atomic.Bool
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
	c := &decoyConn{Conn: conn, raw: raw, addr: addr, ipv6: addr.IP.To4() == nil, opt: opt, ctx: ctx, controllers: controllers}
	if opt.drop.kind == dropAuto {
		c.key = ttlKey(conn.LocalAddr(), addr)
	}
	return c, nil
}

func (c *decoyConn) spoof(p []byte, skip int, first bool) (int, error) {
	divert := c.useDivert()
	if !divert && !c.ipv6 {
		c.opt.least = shortestResend
	}
	plan, ok := buildDecoyPlan(p[skip:], c.opt)
	if !ok {
		return c.unchanged(p, plan.why)
	}
	if plan.why != "" && c.opt.strict {
		return c.unchanged(p, "the decoy would fall back to "+plan.how+": "+plan.why)
	}
	drop, ok := c.pickDrop()
	if !ok {
		why := "no way to drop the decoy is known"
		if drop.kind == dropMD5 {
			why = drop.String() + " needs WinDivert, which needs xray to run as administrator (x86 builds only)"
			if c.opt.transmitFile {
				why = drop.String() + " needs WinDivert, which transmitfile turns off"
			}
		}
		return c.unchanged(p, why)
	}
	pre := p[:skip]
	before := connInfo(c.raw)
	sent := 0
	if len(pre) > 0 {
		n, err := c.Conn.Write(pre)
		sent += n
		if err != nil {
			return sent, err
		}
		// the prefix must leave before the drop is set
		left := false
		_ = c.raw.Control(func(fd uintptr) { left = waitOut(windows.Handle(fd), before, uint64(n)) })
		if !left {
			n, err := c.unchanged(p[sent:], "the bytes before the ClientHello did not leave")
			return sent + n, err
		}
	}
	if first {
		// set before the send: the answer can arrive before it returns
		c.drop, c.end, c.before, c.divert = drop, len(pre)+len(plan.real), before, divert
		if sid := helloSessionID(plan.decoy); sid != nil && !bytes.Equal(sid, helloSessionID(p)) {
			c.sid.Store(&sid)
		}
	}
	var queued bool
	var err error
	acked := make(chan struct{})
	if divert {
		queued, err = c.divertSend(plan.real, plan.decoy, drop)
	} else {
		queued, err = decoySend(c.ctx, c.raw, plan.real, plan.decoy, drop, c.ipv6, acked)
	}
	switch _, intact := err.(noDecoy); {
	case err == nil:
		if first {
			Count("sent")
			go c.watchDecoy()
		}
		by := "TransmitFile"
		if divert {
			by = "WinDivert"
		}
		if plan.why != "" {
			errors.LogWarning(c.ctx, "Decoy222: ", plan.how, " decoy sent to ", c.addr, " with ", drop, " by ", by, ", ", plan.why)
		} else {
			errors.LogInfo(c.ctx, "Decoy222: ", plan.how, " decoy sent to ", c.addr, " with ", drop, " by ", by)
		}
	case intact && !c.opt.strict:
		Count("unchanged")
		errors.LogWarning(c.ctx, "Decoy222: sent unchanged to ", c.addr, ", ", err)
	case !queued:
		n, err := c.unchanged(p[sent:], "the decoy could not be sent: "+err.Error())
		return sent + n, err
	default:
		errors.LogWarning(c.ctx, "Decoy222: closed the connection to ", c.addr, ": ", err)
		c.Conn.Close()
		return sent, err
	}
	sent += len(plan.real)
	if len(plan.tail) > 0 {
		n, err := c.Conn.Write(plan.tail)
		if err != nil {
			return min(sent+n, len(p)), err
		}
		if !divert && !c.ipv6 {
			c.shortResend(len(plan.real), acked)
		}
	}
	return len(p), nil
}

// shortResend makes Windows' resend of the first part as long as that part, n bytes: Windows
// fills it up to a full packet with bytes that follow, which the server has. Packets stay that
// short until the server has the first part. It needs Windows 10 2004 or later.
func (c *decoyConn) shortResend(n int, acked <-chan struct{}) {
	before := connInfo(c.raw)
	if before == nil || n >= int(before.Mss) || keepResend.Load() {
		return
	}
	mtu := max(n, shortestResend) + 40
	if before.Timestamps {
		mtu += 12
	}
	limited := false
	_ = c.raw.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		// a limit the user set stays, -1 is none
		if old, err := windows.GetsockoptInt(h, windows.IPPROTO_IP, ipUserMTU); err == nil && old == -1 {
			limited = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUserMTU, mtu) == nil
		}
	})
	if !limited {
		return
	}
	go func() {
		<-acked
		var after *tcpInfo
		_ = c.raw.Control(func(fd uintptr) {
			h := windows.Handle(fd)
			_ = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUserMTU, -1)
			// Windows works out the packet size again when the IP options are set, here to none
			_ = windows.Setsockopt(h, windows.IPPROTO_IP, ipOptions, &ipOptionNops[0], 0)
			after = handleInfo(h)
		})
		if after != nil && after.Mss < before.Mss {
			keepResend.Store(true)
			errors.LogWarning(c.ctx, "Decoy222: packets to ", c.addr, " stay at ", after.Mss, " bytes, later connections keep Windows' long resend")
		}
	}()
}

func (c *decoyConn) reportReached() {
	if !c.reported.CompareAndSwap(false, true) {
		return
	}
	// answered after a retransmit: most likely the resend still carried the decoy
	if info := connInfo(c.raw); !c.divert && info != nil && c.before != nil && info.BytesRetrans > c.before.BytesRetrans {
		Count("noswap")
		errors.LogWarning(c.ctx, "Decoy222: the decoy reached ", c.addr, " in a retransmit, the TransmitFile swap may not work here")
	} else {
		errors.LogWarning(c.ctx, "Decoy222: the decoy sent with ", c.drop, " reached ", c.addr)
	}
	if c.key != "" {
		Count("reached")
		ttls.reached(c.key, c.drop)
	}
}

func (c *decoyConn) autoTTL() int {
	return ttls.decoyTTL(c.key, func() int {
		hop := measureHop(c.ctx, c.raw, c.LocalAddr(), c.addr, c.ipv6, c.controllers)
		errors.LogDebug(c.ctx, "Decoy222: hop ", hop, " for ", c.addr)
		return hop
	})
}

// noDecoy: the real bytes went out intact, only the decoy did not.
type noDecoy string

func (e noDecoy) Error() string { return string(e) }

// silent: nothing came back since the decoy, not even a SACK.
func (c *decoyConn) silent(info *tcpInfo) bool {
	b := c.before
	return b != nil && !c.resent.Load() && info.DupAcks == b.DupAcks && info.BytesIn == b.BytesIn && info.acked() == b.acked()
}

// watchDecoy judges the decoy by SIO_TCP_INFO: no data back means the drop broke the
// connection.
func (c *decoyConn) watchDecoy() {
	before := c.before
	if before == nil {
		return
	}
	acked := false
	deadline := time.Now().Add(decoyAckWait)
	rtt := before.RttUs
	if before.SynRetrans > 0 {
		// a guess, or what Windows remembers of the address
		rtt = 0
	}
	lost := time.Now().Add(silentWait(rtt))
	for wait := 5 * time.Millisecond; ; wait = min(2*wait, 100*time.Millisecond) {
		info := connInfo(c.raw)
		if info == nil {
			return
		}
		if !acked && info.InFlight == 0 && info.BytesOut-before.BytesOut >= uint64(c.end) {
			acked, deadline = true, time.Now().Add(decoyVerdictWait)
			// all acked with no retransmit: the server took the decoy itself
			if info.BytesRetrans == before.BytesRetrans && !c.resent.Load() {
				c.reportReached()
			}
		}
		if info.BytesIn > before.BytesIn {
			if c.key != "" {
				ttls.worked(c.key)
			}
			return
		}
		if info.State != tcpEstablished || !time.Now().Before(deadline) {
			if c.key != "" && !c.reported.Load() {
				Count("noreply")
				errors.LogWarning(c.ctx, "Decoy222: no answer from ", c.addr, " after the decoy sent with ", c.drop)
				ttls.failed(c.key, c.drop)
			}
			return
		}
		if time.Now().After(lost) && c.silent(info) {
			c.giveUp()
			return
		}
		time.Sleep(wait)
	}
}

func takeSlot(ctx context.Context) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
	}
	if now, last := time.Now().Unix(), slotWarned.Load(); now-last >= 10 && slotWarned.CompareAndSwap(last, now) {
		errors.LogWarning(ctx, "Decoy222: Windows sends two TransmitFile decoys at a time, new connections wait")
	}
	select {
	case slots <- struct{}{}:
		return true
	case <-time.After(slotWait):
		return false
	}
}

// decoyFile holds the decoy in a file TransmitFile sends from the file cache: TCP keeps the
// cache pages, so a write to the file changes what a retransmission sends.
type decoyFile struct {
	file    *os.File
	event   windows.Handle
	ov      windows.Overlapped
	started bool
}

// Windows deletes a decoy file when its handle closes, a kill included. Only a power cut
// leaves one, and a file another xray still holds open can't be removed.
var sweepStale = sync.OnceFunc(func() {
	stale, _ := filepath.Glob(filepath.Join(os.TempDir(), "xray-decoy-*"))
	for _, path := range stale {
		_ = os.Remove(path)
	}
})

func newDecoyFile(decoy []byte) (*decoyFile, error) {
	sweepStale()
	path := filepath.Join(os.TempDir(), fmt.Sprintf("xray-decoy-%d-%d", os.Getpid(), fileSerial.Add(1)))
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	fh, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.CREATE_ALWAYS, windows.FILE_ATTRIBUTE_TEMPORARY|windows.FILE_FLAG_DELETE_ON_CLOSE, 0)
	if err != nil {
		return nil, fmt.Errorf("decoy file: %w", err)
	}
	t := &decoyFile{file: os.NewFile(uintptr(fh), path)}
	if _, err = t.file.WriteAt(decoy, 0); err == nil {
		t.event, err = windows.CreateEvent(nil, 1, 0, nil)
	}
	if err != nil {
		t.file.Close()
		return nil, fmt.Errorf("decoy file: %w", err)
	}
	// the low bit keeps the completion off the Go runtime's completion port
	t.ov.HEvent = t.event | 1
	return t, nil
}

func (t *decoyFile) send(h windows.Handle, real []byte, drop decoyDrop, ipv6 bool) (queued bool, err error) {
	before := handleInfo(h)
	if before == nil {
		return false, fmt.Errorf("needs Windows 10 1703 or later (no SIO_TCP_INFO)")
	}
	undo, err := setDrop(h, drop, ipv6)
	if err != nil {
		return false, fmt.Errorf("failed to set %v: %w", drop, err)
	}
	n := uint32(len(real))
	if err = windows.TransmitFile(h, windows.Handle(t.file.Fd()), n, n, &t.ov, nil, windows.TF_USE_KERNEL_APC|windows.TF_WRITE_BEHIND); err != nil && err != windows.ERROR_IO_PENDING {
		_ = undo()
		return false, fmt.Errorf("TransmitFile failed: %w", err)
	}
	t.started = true
	if !waitOut(h, before, uint64(n)) {
		// still in the kernel, where a swap would send the real bytes with the drop: the
		// caller closes
		_ = windows.CancelIoEx(h, &t.ov)
		_ = undo()
		return true, fmt.Errorf("the decoy was not sent within %v", decoyQueueWait)
	}
	// the decoy may still sit in a queue below TCP (Wi-Fi, a tunnel adapter)
	time.Sleep(min(max(decoySettle, time.Duration(before.RttUs)*time.Microsecond), decoySettleMost))
	_, err = t.file.WriteAt(real, 0)
	// restore at once: the retransmit must carry the swapped-in real bytes without the drop
	if rerr := undo(); err == nil && rerr != nil {
		err = fmt.Errorf("failed to restore the socket after %v: %w", drop, rerr)
	}
	return true, err
}

func waitOut(h windows.Handle, before *tcpInfo, n uint64) bool {
	if before == nil {
		return true
	}
	for deadline := time.Now().Add(decoyQueueWait); time.Now().Before(deadline); time.Sleep(decoyPoll) {
		if info := handleInfo(h); info == nil || info.BytesOut-before.BytesOut >= n {
			return info != nil
		}
	}
	return false
}

// finish frees the slot once Windows is done with the file: at the ack of the resent bytes.
func (t *decoyFile) finish(raw syscall.RawConn, acked chan<- struct{}) {
	if t.started {
		if s, _ := windows.WaitForSingleObject(t.event, uint32(decoyAckWait/time.Millisecond)); s != windows.WAIT_OBJECT_0 {
			_ = raw.Control(func(fd uintptr) { _ = windows.CancelIoEx(windows.Handle(fd), &t.ov) })
			_, _ = windows.WaitForSingleObject(t.event, windows.INFINITE)
		}
	}
	close(acked)
	t.file.Close()
	_ = windows.CloseHandle(t.event)
	<-slots
}

// decoySend: queued false means nothing was sent. acked closes when the server has real.
func decoySend(ctx context.Context, raw syscall.RawConn, real, decoy []byte, drop decoyDrop, ipv6 bool, acked chan<- struct{}) (queued bool, err error) {
	if len(real) != len(decoy) || len(real) == 0 {
		return false, fmt.Errorf("internal error, the decoy and the real bytes differ in length")
	}
	if !takeSlot(ctx) {
		return false, fmt.Errorf("no free TransmitFile slot within %v", slotWait)
	}
	t, err := newDecoyFile(decoy)
	if err != nil {
		<-slots
		return false, err
	}
	if cerr := raw.Control(func(fd uintptr) { queued, err = t.send(windows.Handle(fd), real, drop, ipv6) }); cerr != nil {
		err = cerr
	}
	go t.finish(raw, acked)
	return queued, err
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
	return measureHop(ctx, raw, conn.LocalAddr(), addr, addr.IP.To4() == nil, nil)
}

// measureHop returns the lowest TTL whose SYN completes, 0 when none does, -1 when the real
// socket is closed already. The probes leave from its local IP to take its route.
func measureHop(ctx context.Context, raw syscall.RawConn, local net.Addr, remote *net.TCPAddr, ipv6 bool, controllers []Controller) int {
	var info *tcpInfo
	if raw.Control(func(fd uintptr) { info = handleInfo(windows.Handle(fd)) }) != nil {
		return -1
	}
	h := &hopProbe{ctx: context.WithoutCancel(ctx), controllers: controllers, remote: remote.String(), ipv6: ipv6, wait: hopWait}
	if la, ok := local.(*net.TCPAddr); ok {
		h.local = &gonet.TCPAddr{IP: la.IP, Zone: la.Zone}
	}
	// a probe completes one round trip after it left, and the handshake just measured that
	if info != nil && info.RttUs > 0 {
		h.wait = min(hopWait, 2*time.Duration(info.RttUs)*time.Microsecond+100*time.Millisecond)
	}
	return searchHop(h.round)
}

type hopProbe struct {
	ctx         context.Context
	controllers []Controller
	remote      string
	local       gonet.Addr
	ipv6        bool
	wait        time.Duration
}

func (h *hopProbe) dial(ctx context.Context, ttl int) bool {
	d := gonet.Dialer{LocalAddr: h.local, Control: func(network, address string, rc syscall.RawConn) error {
		for _, ctl := range h.controllers {
			if err := ctl(network, address, rc); err != nil {
				return err
			}
		}
		level, opt := ttlSockopt(h.ipv6)
		var err error
		if cerr := rc.Control(func(fd uintptr) { err = windows.SetsockoptInt(windows.Handle(fd), level, opt, ttl) }); cerr != nil {
			return cerr
		}
		return err
	}}
	conn, err := d.DialContext(ctx, "tcp", h.remote)
	if err != nil {
		return false
	}
	// linger 0: a reset, so no probe stays half open at the server or in TIME_WAIT
	if tc, ok := conn.(*gonet.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	conn.Close()
	return true
}

func (h *hopProbe) round(ttls []int) int {
	ctx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	got := make(chan int, len(ttls))
	for _, ttl := range ttls {
		go func() {
			if !h.dial(ctx, ttl) {
				ttl = 0
			}
			got <- ttl
		}()
	}
	hop := 0
	start := time.Now()
	deadline := start.Add(h.wait)
	for range ttls {
		select {
		case ttl := <-got:
			if ttl > 0 && (hop == 0 || ttl < hop) {
				if grace := max(hopGrace, time.Since(start)/4); hop == 0 && time.Until(deadline) > grace {
					deadline = time.Now().Add(grace)
				}
				hop = ttl
			}
		case <-time.After(time.Until(deadline)):
			return hop
		}
	}
	return hop
}
