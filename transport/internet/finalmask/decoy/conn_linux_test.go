//go:build linux

package decoy

import (
	"context"
	"io"
	"net"
	"os"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

func TestClassify(t *testing.T) {
	before := &unix.TCPInfo{Total_retrans: 1, Bytes_retrans: 100}
	cases := []struct {
		after unix.TCPInfo
		want  outcome
	}{
		{unix.TCPInfo{Total_retrans: 1, Bytes_retrans: 100}, outcomeReached},
		{unix.TCPInfo{Total_retrans: 2, Bytes_retrans: 400}, outcomeDropped},
		{unix.TCPInfo{Total_retrans: 2, Bytes_retrans: 100}, outcomeDropped},
	}
	for _, c := range cases {
		if got := classify(before, &c.after); got != c.want {
			t.Errorf("%+v: got %v, want %v", c.after, got, c.want)
		}
	}
}

func loopbackConn(t *testing.T, d *net.Dialer) (net.Listener, net.Conn, syscall.RawConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	conn, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	raw, _ := conn.(*net.TCPConn).SyscallConn()
	return ln, conn, raw
}

func TestMeasureHopLoopback(t *testing.T) {
	ln, _, raw := loopbackConn(t, &net.Dialer{})
	if hop := measureHop(context.Background(), raw, ln.Addr().(*net.TCPAddr), false); hop != 1 {
		t.Fatalf("got hop %d, want 1", hop)
	}
}

func openFDs(t *testing.T) int {
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(fds)
}

func TestMeasureHopClosesEverySocket(t *testing.T) {
	ln, _, raw := loopbackConn(t, &net.Dialer{})
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := closed.Addr().(*net.TCPAddr)
	closed.Close()
	before := openFDs(t)
	if hop := measureHop(context.Background(), raw, refused, false); hop != 0 {
		t.Fatalf("a closed port: got hop %d, want 0", hop)
	}
	if hop := measureHop(context.Background(), raw, ln.Addr().(*net.TCPAddr), false); hop != 1 {
		t.Fatalf("got hop %d, want 1", hop)
	}
	if after := openFDs(t); after != before {
		t.Fatalf("%d fds open before, %d after", before, after)
	}
}

func TestMeasureHopRunsTheDialerControllers(t *testing.T) {
	internet.ControllersLock.Lock()
	old := internet.Controllers
	var probes atomic.Int32
	internet.Controllers = append(slices.Clone(old), func(network, address string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			if network == "tcp4" && fd > 0 {
				probes.Add(1)
			}
		})
	})
	internet.ControllersLock.Unlock()
	defer func() {
		internet.ControllersLock.Lock()
		internet.Controllers = old
		internet.ControllersLock.Unlock()
	}()
	ln, _, raw := loopbackConn(t, &net.Dialer{})
	if hop := measureHop(context.Background(), raw, ln.Addr().(*net.TCPAddr), false); hop != 1 {
		t.Fatalf("got hop %d, want 1", hop)
	}
	if probes.Load() != hopMost*hopTries {
		t.Fatalf("the controllers saw %d probes, want %d", probes.Load(), hopMost*hopTries)
	}
}

func TestMeasureHopCopiesSocketRoute(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("SO_MARK needs root")
	}
	d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP{127, 0, 0, 5}}, Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, 0x2a)
			_ = unix.BindToDevice(int(fd), "lo")
		})
	}}
	ln, _, raw := loopbackConn(t, d)
	defer func() { hopSocketHook = nil }()
	probes := 0
	hopSocketHook = func(fd int) {
		probes++
		mark, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK)
		dev, _ := unix.GetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
		sa, _ := unix.Getsockname(fd)
		local, _ := sa.(*unix.SockaddrInet4)
		if mark != 0x2a || dev != "lo" || local == nil || local.Addr != [4]byte{127, 0, 0, 5} {
			t.Errorf("probe %d: mark %#x, device %q, local %+v", probes, mark, dev, sa)
		}
	}
	if hop := measureHop(context.Background(), raw, ln.Addr().(*net.TCPAddr), false); hop != 1 {
		t.Fatalf("got hop %d, want 1", hop)
	}
	if probes != hopMost*hopTries {
		t.Fatalf("%d probes, want %d", probes, hopMost*hopTries)
	}
}

func TestVerdict(t *testing.T) {
	defer func(old *ttlCache, wait time.Duration) { ttls, decoyVerdictWait = old, wait }(ttls, decoyVerdictWait)
	decoyVerdictWait = 100 * time.Millisecond
	for _, server := range []string{"data", "reset", "close", "silent"} {
		ttls = newTTLCache()
		now := time.Now()
		ttls.m["k"] = &ttlEntry{hop: 19, margin: ttlMargin, fails: 1, at: now, until: now.Add(ttlLifetime)}
		ln, conn, raw := loopbackConn(t, &net.Dialer{})
		s, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		before := tcpInfo(raw)
		switch server {
		case "data":
			_, _ = s.Write([]byte("x"))
			defer s.Close()
		case "reset":
			_ = s.(*net.TCPConn).SetLinger(0)
			s.Close()
		case "close":
			s.Close()
		case "silent":
			defer s.Close()
		}
		(&decoyConn{Conn: conn, ctx: context.Background(), key: "k", used: 17}).verdict(raw, before, before)
		e := ttls.m["k"]
		// data resets the fails; a reset, a close or silence is the 2nd fail, which expires the entry early
		early := e != nil && !e.until.After(e.at.Add(ttlRetry))
		if server == "data" && (e == nil || e.fails != 0 || early) || server != "data" && !early {
			t.Fatalf("server %s: entry %+v", server, e)
		}
	}
}

// The decoy reached the server, the server answered it, and the client closed at once: the
// watch must still see it, from the TCP_INFO Close read.
func TestWatchSeesAReachBehindAQuickClose(t *testing.T) {
	defer func(old *ttlCache) { ttls = old }(ttls)
	ttls = newTTLCache()
	ttls.m["k"] = &ttlEntry{hop: 19, margin: ttlMargin, at: time.Now(), until: time.Now().Add(ttlLifetime)}
	ln, conn, raw := loopbackConn(t, &net.Dialer{})
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := &decoyConn{Conn: conn, opt: &decoyOption{mode: dropAuto}, ctx: context.Background(), key: "k", used: 17, end: 5}
	before := tcpInfo(raw)
	if _, err := conn.Write([]byte("decoy")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	if _, err := s.Read(buf); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte("answer to the decoy")); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(buf); err != nil {
		t.Fatal(err)
	}
	c.Close()
	c.watchDecoy(raw, before, decoyDrop{kind: dropTTL, ttl: 17}, 5)
	if e := ttls.m["k"]; e.ttl() != 16 || e.fails != 0 {
		t.Fatalf("a reach seen at the close must lower the TTL and not count as a failure: TTL %d, fails %d", e.ttl(), e.fails)
	}
}

// What Close read last decides: the decoy is acked when the stream is acked up to its end,
// whatever was written after it (the client's alert) and whether the peer reset since.
func TestWatchJudgesByTheDecoyBytes(t *testing.T) {
	defer func(old *ttlCache) { ttls = old }(ttls)
	before := &unix.TCPInfo{Bytes_acked: 1, Bytes_received: 1}
	for _, c := range []struct {
		name    string
		closing unix.TCPInfo
		want    int
	}{
		{"decoy acked, an alert still unacked", unix.TCPInfo{Bytes_acked: 1581, Unacked: 1, Bytes_received: 2800, State: unix.BPF_TCP_ESTABLISHED}, 16},
		{"decoy acked, then reset by the peer", unix.TCPInfo{Bytes_acked: 1581, Bytes_received: 2800, State: unix.BPF_TCP_CLOSE}, 16},
		{"decoy resent, then acked", unix.TCPInfo{Bytes_acked: 1581, Total_retrans: 1, Bytes_retrans: 292, Bytes_received: 2800, State: unix.BPF_TCP_ESTABLISHED}, 17},
		{"only a part of the decoy acked", unix.TCPInfo{Bytes_acked: 101, Unacked: 1, State: unix.BPF_TCP_ESTABLISHED}, 17},
	} {
		ttls = newTTLCache()
		ttls.m["k"] = &ttlEntry{hop: 19, margin: ttlMargin, at: time.Now(), until: time.Now().Add(ttlLifetime)}
		_, conn, raw := loopbackConn(t, &net.Dialer{})
		conn.Close()
		d := &decoyConn{Conn: conn, opt: &decoyOption{mode: dropAuto}, ctx: context.Background(), key: "k", used: 17, end: 292}
		d.closing.Store(&c.closing)
		d.watchDecoy(raw, before, decoyDrop{kind: dropTTL, ttl: 17}, 292)
		if got := ttls.m["k"].ttl(); got != c.want {
			t.Errorf("%s: TTL %d, want %d", c.name, got, c.want)
		}
	}
}

func TestReadSpotsAnAnsweredDecoy(t *testing.T) {
	defer func(old *ttlCache) { ttls = old }(ttls)
	hello := func(sid byte) []byte {
		b := make([]byte, tlsSessionIDAt+1+32)
		b[0], b[tlsSessionIDAt] = tlsHandshakeRecord, 32
		b[tlsSessionIDAt+1] = sid
		return b
	}
	// the real ClientHello has session ID 1, the decoy 2; 3 is a TLS 1.2 server's own ID
	for _, c := range []struct {
		answer byte
		want   int
	}{{1, 17}, {2, 16}, {3, 17}} {
		ttls = newTTLCache()
		ttls.m["k"] = &ttlEntry{hop: 19, margin: ttlMargin, at: time.Now(), until: time.Now().Add(ttlLifetime)}
		client, server := net.Pipe()
		conn := &decoyConn{Conn: client, ctx: context.Background(), key: "k", used: 17}
		sid := helloSessionID(hello(2))
		conn.sid.Store(&sid)
		// the answer is written on another goroutine than the one reading, as a proxy does
		go func() { server.Write(hello(c.answer)); server.Close() }()
		conn.Read(make([]byte, 100))
		if got := ttls.m["k"].ttl(); got != c.want {
			t.Errorf("ServerHello session ID %d: TTL %d, want %d", c.answer, got, c.want)
		}
	}
}

func TestPickDropFallback(t *testing.T) {
	defer func(old *ttlCache) { ttls = old }(ttls)
	ttls = newTTLCache()
	until := time.Now().Add(ttlLifetime)
	ttls.m["near"] = &ttlEntry{hop: 3, margin: ttlMargin, at: time.Now(), until: until}
	ttls.m["far"] = &ttlEntry{hop: 19, margin: ttlMargin, at: time.Now(), until: until}
	ttls.m["options reached"] = &ttlEntry{hop: 3, margin: ttlMargin, optionsBad: true, at: time.Now(), until: until}
	cases := []struct {
		key        string
		noop, ipv6 bool
		want       decoyDrop
	}{
		{"near", true, false, decoyDrop{kind: dropOptions}},
		{"near", false, false, decoyDrop{}},
		{"near", true, true, decoyDrop{}},
		{"far", true, false, decoyDrop{kind: dropTTL, ttl: 17}},
		{"options reached", true, false, decoyDrop{}},
	}
	for _, c := range cases {
		conn := &decoyConn{opt: &decoyOption{noopFallback: c.noop}, ipv6: c.ipv6, key: c.key}
		if got := conn.pickDrop(); got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}

func TestMD5Sig(t *testing.T) {
	s := md5Sig(net.IP{10, 1, 2, 3}, []byte("k"))
	a := (*[128]byte)(unsafe.Pointer(&s.Addr))
	if *(*uint16)(unsafe.Pointer(&a[0])) != unix.AF_INET || string(a[4:8]) != "\x0a\x01\x02\x03" || s.Keylen != 1 || s.Key[0] != 'k' {
		t.Fatalf("IPv4: %+v", s)
	}
	ip := net.ParseIP("2001:db8::1")
	s = md5Sig(ip, nil)
	a = (*[128]byte)(unsafe.Pointer(&s.Addr))
	if *(*uint16)(unsafe.Pointer(&a[0])) != unix.AF_INET6 || !net.IP(a[8:24]).Equal(ip) || s.Keylen != 0 {
		t.Fatalf("IPv6: %+v", s)
	}
}

func TestWmemAlloc(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, _ := conn.(*net.TCPConn).SyscallConn()
	if v := wmemAlloc(raw); v < 0 {
		t.Fatal("SO_MEMINFO is not readable")
	}
}

func decoyLoopback(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b := make([]byte, 5)
		_, _ = io.ReadFull(c, b)
		got <- b
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, _ := conn.(*net.TCPConn).SyscallConn()
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := decoySend(raw, nil, []byte("real"), []byte("fake"), decoyDrop{kind: dropTTL, ttl: 64}, false); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-got:
		if string(b[1:]) != "real" && string(b[1:]) != "fake" {
			t.Fatalf("got %q", b)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nothing received")
	}
}

func TestDecoySendMemfd(t *testing.T) {
	decoyNoMemfd.Store(false)
	b, err := newDecoyBuffer([]byte("fake"))
	if err != nil {
		t.Fatal(err)
	}
	if b.memfd < 0 {
		t.Fatal("memfd_create works here, the memfd path must be used")
	}
	b.close()
	decoyLoopback(t)
}

func TestDecoySendFallsBackToVmsplice(t *testing.T) {
	defer func(f func(string, int) (int, error)) { decoyMemfdCreate = f; decoyNoMemfd.Store(false) }(decoyMemfdCreate)
	for _, e := range []error{unix.EPERM, unix.ENOSYS} {
		decoyNoMemfd.Store(false)
		decoyMemfdCreate = func(string, int) (int, error) { return -1, e }
		b, err := newDecoyBuffer([]byte("fake"))
		if err != nil {
			t.Fatal(err)
		}
		if b.memfd >= 0 || b.pipe[0] < 0 || string(b.mem) != "fake" {
			t.Fatalf("%v: want the vmsplice buffer, got memfd %d pipe %v", e, b.memfd, b.pipe)
		}
		b.close()
		if !decoyNoMemfd.Load() {
			t.Fatalf("%v: a failed memfd_create must be remembered", e)
		}
		decoyLoopback(t)
	}
}

func TestDecoyRefusesTcpFastOpen(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT, 1) })
	}}
	conn, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := newDecoyConn(conn, &decoyOption{decoy: "example.com", mode: dropTTL, ttl: 5}); err == nil {
		t.Fatal("decoy with tcpFastOpen must be refused")
	}
}

func TestDecoyMustBeTheLastMask(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, err := newDecoyConn(a, &decoyOption{decoy: "example.com"}); err == nil {
		t.Fatal("a connection without a socket must be refused")
	}
}

func TestDecoyRetransmitsRealBytes(t *testing.T) {
	if os.Getenv("XRAY_DECOY_DROP_TTL") != "2" {
		t.Skip("needs a rule dropping TTL 2 packets arriving on lo")
	}
	for _, noMemfd := range []bool{false, true} {
		decoyNoMemfd.Store(noMemfd)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan string, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			b := make([]byte, 9)
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, _ := io.ReadFull(c, b)
			got <- string(b[:n])
		}()
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := conn.(*net.TCPConn).SyscallConn()
		before := tcpInfo(raw)
		if err := decoySend(raw, nil, []byte("REAL-SNI!"), []byte("decoy-sni"), decoyDrop{kind: dropTTL, ttl: 2}, false); err != nil {
			t.Fatal(err)
		}
		if b := <-got; b != "REAL-SNI!" {
			t.Fatalf("vmsplice %v: server got %q", noMemfd, b)
		}
		if after := tcpInfo(raw); after == nil || !(after.Total_retrans > before.Total_retrans || after.Bytes_retrans > before.Bytes_retrans) {
			t.Fatalf("vmsplice %v: the real bytes arrived without a retransmission, the decoy was not dropped: %+v %+v", noMemfd, before, after)
		}
		conn.Close()
		ln.Close()
	}
	decoyNoMemfd.Store(false)
}
