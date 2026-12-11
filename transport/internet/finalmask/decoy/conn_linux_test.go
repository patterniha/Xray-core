//go:build linux

package decoy

import (
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestDropForHops(t *testing.T) {
	if d := dropForHops(12, false); d.ttl != 10 || d.noop {
		t.Errorf("12 hops: %+v", d)
	}
	for _, hops := range []int{0, 1, 2} {
		if d := dropForHops(hops, false); !d.noop {
			t.Errorf("%d hops on IPv4 must fall back to IP options: %+v", hops, d)
		}
		if d := dropForHops(hops, true); d.noop || d.ttl != 0 {
			t.Errorf("%d hops on IPv6 has no fallback: %+v", hops, d)
		}
	}
}

func TestDecoyReached(t *testing.T) {
	before := &unix.TCPInfo{Total_retrans: 1, Bytes_retrans: 100}
	if !decoyReached(before, &unix.TCPInfo{Total_retrans: 1, Bytes_retrans: 100}) {
		t.Error("acked without a retransmission means the decoy reached the server")
	}
	if decoyReached(before, &unix.TCPInfo{Total_retrans: 2, Bytes_retrans: 400}) {
		t.Error("a retransmission carried the real bytes")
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
	_ = raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPING, decoyStampFlags)
	})
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if !waitStamp(raw) {
		t.Fatal("no software TX timestamp on loopback")
	}
	if _, err := decoySend(raw, []byte("real"), []byte("fake"), decoyDrop{ttl: 64}, false); err != nil {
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

func TestDecoyDropUsable(t *testing.T) {
	if (decoyDrop{}).usable(false) || (decoyDrop{}).usable(true) || (decoyDrop{noop: true}).usable(true) {
		t.Error("no TTL and no IPv4 options is not a drop")
	}
	if !(decoyDrop{ttl: 3}).usable(true) || !(decoyDrop{noop: true}).usable(false) {
		t.Error("a TTL or IPv4 options is a drop")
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
	if _, err := newDecoyConn(conn, &decoyOption{decoy: "example.com", drop: 5}); err == nil {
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
		before, err := decoySend(raw, []byte("REAL-SNI!"), []byte("decoy-sni"), decoyDrop{ttl: 2}, false)
		if err != nil {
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
