//go:build linux

package decoy

import (
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestClassify(t *testing.T) {
	before := &unix.TCPInfo{Total_retrans: 1, Bytes_retrans: 100}
	cases := []struct {
		after     unix.TCPInfo
		probeDied bool
		want      outcome
	}{
		{unix.TCPInfo{Total_retrans: 1, Bytes_retrans: 100}, false, outcomeReached},
		{unix.TCPInfo{Total_retrans: 2, Bytes_retrans: 400}, false, outcomeDropped},
		{unix.TCPInfo{Total_retrans: 2, Bytes_retrans: 101}, true, outcomeReached},
		{unix.TCPInfo{Total_retrans: 2, Bytes_retrans: 300}, true, outcomeDropped},
		{unix.TCPInfo{Total_retrans: 2, Bytes_retrans: 100}, true, outcomeUnknown},
	}
	for _, c := range cases {
		if got := classify(before, &c.after, c.probeDied); got != c.want {
			t.Errorf("%+v probe died %v: got %v, want %v", c.after, c.probeDied, got, c.want)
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
