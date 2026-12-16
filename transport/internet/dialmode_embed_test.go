//go:build unix || windows

package internet_test

import (
	"bytes"
	"context"
	gotls "crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/decoy"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type writeLog struct {
	*net.TCPConn
	writes [][]byte
}

func (w *writeLog) Write(p []byte) (int, error) {
	w.writes = append(w.writes, bytes.Clone(p))
	return w.TCPConn.Write(p)
}

func listen(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			s, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer s.Close()
				_ = s.SetDeadline(time.Now().Add(5 * time.Second))
				serve(s)
			}()
		}
	}()
	return ln.Addr().String()
}

func tlsServer(t *testing.T, config *gotls.Config) (string, chan string) {
	c, _ := cert.MustGenerate(nil, cert.DNSNames("real.example"))
	pair, err := gotls.X509KeyPair(c.ToPEM())
	if err != nil {
		t.Fatal(err)
	}
	config.Certificates = []gotls.Certificate{pair}
	seen := make(chan string, 8)
	addr := listen(t, func(s net.Conn) {
		tc := gotls.Server(s, config)
		if err := tc.Handshake(); err != nil {
			seen <- "error: " + err.Error()
			return
		}
		seen <- tc.ConnectionState().ServerName + " " + tc.ConnectionState().NegotiatedProtocol
	})
	return addr, seen
}

// embedDial returns an embed conn over a logged TCP conn and a check that its TTL is unchanged.
func embedDial(t *testing.T, addr, spec string) (net.Conn, *writeLog, func()) {
	t.Helper()
	opt, ok := decoy.Parse(spec)
	if !ok {
		t.Fatal("parse ", spec)
	}
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	log := &writeLog{TCPConn: raw.(*net.TCPConn)}
	sc, _ := log.SyscallConn()
	ttl, err := internet.GetSocketTTL(sc, false)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := internet.NewEmbedConn(context.Background(), log, opt)
	if err != nil {
		t.Fatal(err)
	}
	return conn, log, func() {
		t.Helper()
		if after, err := internet.GetSocketTTL(sc, false); err != nil || after != ttl {
			t.Errorf("TTL %d before, %d after: %v", ttl, after, err)
		}
	}
}

func suiteCount(hello []byte) int {
	at := 43 + 1 + int(hello[43])
	return (int(hello[at])<<8 | int(hello[at+1])) / 2
}

func checkEmbedWrites(t *testing.T, writes [][]byte) {
	t.Helper()
	if len(writes) < 2 {
		t.Fatal("want the ClientHello in two writes, got ", len(writes))
	}
	first, second := writes[0], writes[1]
	if bytes.Contains(first, []byte("decoy.example")) || bytes.Contains(first, []byte("real.example")) {
		t.Error("a whole name in the low TTL part")
	}
	if len(second) < 6 || second[0] != 0x16 || second[5] != 0x01 {
		t.Errorf("the second write is not a ClientHello: % x", second[:min(len(second), 16)])
	}
	if at := bytes.Index(second, []byte("decoy.example")); at < 0 || at > 1000 {
		t.Errorf("decoy name at byte %d of the second write", at)
	}
}

func TestEmbedDecoyHandshake(t *testing.T) {
	addr, seen := tlsServer(t, &gotls.Config{NextProtos: []string{"h2", "http/1.1"}})
	for _, tc := range []struct {
		fp, alpn, want string
	}{
		{"chrome", "", "real.example h2"},
		{"firefox", "", "real.example h2"},
		{"safari", "", "real.example h2"},
		{"ios", "", "real.example h2"},
		{"edge", "", "real.example h2"},
		{"randomized", "", "real.example h2"},
		{"chrome", "http/1.1", "real.example http/1.1"},
	} {
		conn, log, checkTTL := embedDial(t, addr, "embed.auto.decoy.example")
		config := &gotls.Config{ServerName: "real.example", InsecureSkipVerify: true}
		if tc.alpn != "" {
			config.NextProtos = []string{tc.alpn}
		}
		u := tls.UClient(conn, config, tls.GetFingerprint(tc.fp)).(*tls.UConn)
		handshake := u.Handshake
		if tc.alpn != "" {
			handshake = func() error { return u.WebsocketHandshakeContext(context.Background()) }
		}
		if err := handshake(); err != nil {
			t.Fatal(tc.fp, ": ", err)
		}
		if got := <-seen; got != tc.want {
			t.Fatalf("%s: server saw %q", tc.fp, got)
		}
		checkEmbedWrites(t, log.writes)
		checkTTL()
		if a, b := suiteCount(log.writes[0]), suiteCount(log.writes[1]); a != b && tc.fp != "randomized" {
			t.Errorf("%s: decoy has %d cipher suites, real hello %d", tc.fp, b, a)
		}
	}
}

func TestEmbedDecoyRetry(t *testing.T) {
	addr, _ := tlsServer(t, &gotls.Config{CurvePreferences: []gotls.CurveID{gotls.CurveP256}})
	for _, fp := range []string{"chrome", "ios"} {
		conn, log, checkTTL := embedDial(t, addr, "embed.auto.decoy.example")
		u := tls.UClient(conn, &gotls.Config{ServerName: "real.example", InsecureSkipVerify: true}, tls.GetFingerprint(fp)).(*tls.UConn)
		if err := u.Handshake(); err != nil {
			t.Fatal(fp, ": ", err)
		}
		checkTTL()
		hellos := 0
		for i, w := range log.writes {
			if bytes.Contains(w, []byte("real.example")) {
				t.Errorf("%s: write %d carries the real name whole", fp, i+1)
			}
			if bytes.Contains(w, []byte("decoy.example")) {
				hellos++
			}
		}
		if hellos != 2 {
			t.Fatalf("%s: decoy in %d writes, want 2 (after a HelloRetryRequest)", fp, hellos)
		}
	}
}

type helloTaker struct {
	net.Conn
	hello func(name string, below int) []byte
}

func (h *helloTaker) SetDecoyHello(f func(name string, below int) []byte) { h.hello = f }

func TestEmbedDecoyClassicHello(t *testing.T) {
	for _, fp := range []string{"chrome", "firefox", "safari", "edge", "ios"} {
		id := tls.GetFingerprint(fp)
		taker := &helloTaker{}
		tls.UClient(taker, &gotls.Config{ServerName: "real.example"}, id)
		if taker.hello == nil {
			t.Fatal(fp, ": no decoy hello offered")
		}
		hello := taker.hello("chatgpt.com", 1<<16)
		want := utls.UClient(nil, &utls.Config{ServerName: "real.example"}, *id)
		if err := want.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		real := append([]byte{0x16, 3, 1, 0, 0}, want.HandshakeState.Hello.Raw...)
		if at := bytes.Index(hello, []byte("chatgpt.com")); at < 0 || at >= 1000 || suiteCount(hello) != suiteCount(real) {
			t.Fatal(fp, ": not this fingerprint's ClientHello for chatgpt.com")
		}
		if taker.hello("chatgpt.com", 10) != nil {
			t.Fatal(fp, ": a decoy over the size limit")
		}
	}
	taker := &helloTaker{}
	tls.UClient(taker, &gotls.Config{ServerName: "real.example"}, &utls.HelloGolang)
	if taker.hello != nil {
		t.Fatal("golang: decoy offered without a uTLS fingerprint")
	}
}

func TestEmbedConnWrite(t *testing.T) {
	addr := listen(t, func(s net.Conn) { _, _ = io.Copy(io.Discard, s) })
	u := utls.UClient(nil, &utls.Config{ServerName: "real.example"}, utls.HelloChrome_Auto)
	if err := u.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	plain := append([]byte{0x16, 3, 1, byte(len(u.HandshakeState.Hello.Raw) >> 8), byte(len(u.HandshakeState.Hello.Raw))}, u.HandshakeState.Hello.Raw...)
	http := []byte("GET / HTTP/1.1\r\n\r\n")
	for _, tc := range []struct {
		spec    string
		p       []byte // nil: a ClientHello with the decoy in it
		writes  int
		wantErr bool
	}{
		{"embed.decoy.example", nil, 2, false},
		{"embed.decoy.example", plain, 1, false},
		{"embed.decoy.example", http, 1, false},
		{"strict.embed.decoy.example", nil, 2, false},
		{"strict.embed.decoy.example", plain, 0, true},
		{"strict.embed.decoy.example", http, 0, true},
	} {
		conn, log, checkTTL := embedDial(t, addr, tc.spec)
		p := tc.p
		if p == nil {
			uc := tls.UClient(conn, &gotls.Config{ServerName: "real.example"}, &utls.HelloChrome_Auto).(*tls.UConn)
			raw := uc.HandshakeState.Hello.Raw
			p = append([]byte{0x16, 3, 1, byte(len(raw) >> 8), byte(len(raw))}, raw...)
		}
		n, err := conn.Write(p)
		if tc.wantErr != (err != nil) || !tc.wantErr && n != len(p) || len(log.writes) != tc.writes {
			t.Errorf("%s, %d bytes: wrote %d in %d writes, %v", tc.spec, len(p), n, len(log.writes), err)
		}
		if tc.writes == 2 {
			checkEmbedWrites(t, log.writes)
		}
		checkTTL()
		if n, err := conn.Write([]byte("x")); n != 1 || err != nil {
			t.Errorf("%s: a later write: %d, %v", tc.spec, n, err)
		}
	}
}
