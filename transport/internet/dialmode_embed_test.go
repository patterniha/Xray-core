//go:build unix || windows

package internet_test

import (
	"bufio"
	"bytes"
	"context"
	gotls "crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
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

func embedHandshake(t *testing.T, addr, name, spec string, fp *utls.ClientHelloID, insecure bool) *writeLog {
	t.Helper()
	opt, ok := decoy.Parse(spec)
	if !ok {
		t.Fatal("parse ", spec)
	}
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	log := &writeLog{TCPConn: raw.(*net.TCPConn)}
	conn, err := internet.NewEmbedConn(context.Background(), log, opt)
	if err != nil {
		t.Fatal(err)
	}
	u := tls.UClient(conn, &gotls.Config{ServerName: name, InsecureSkipVerify: insecure}, fp).(*tls.UConn)
	_ = u.SetDeadline(time.Now().Add(8 * time.Second))
	if err := u.Handshake(); err != nil {
		t.Fatal("handshake: ", err)
	}
	return log
}

func checkEmbedWrites(t *testing.T, log *writeLog, name, real string) {
	t.Helper()
	if len(log.writes) < 2 {
		t.Fatal("want the ClientHello in two writes, got ", len(log.writes))
	}
	first, second := log.writes[0], log.writes[1]
	if bytes.Contains(first, []byte(name)) {
		t.Error("the decoy name is in the low TTL part")
	}
	if real != "" && bytes.Contains(first, []byte(real)) {
		t.Error("the real name is whole in the low TTL part")
	}
	if len(second) < 6 || second[0] != 0x16 || second[5] != 0x01 || !bytes.Contains(second, []byte(name)) {
		t.Errorf("the second write does not start with a ClientHello for %s: % x", name, second[:min(len(second), 16)])
	}
	if at := bytes.Index(second, []byte(name)); at > 1000 {
		t.Errorf("the decoy name sits at byte %d, past the first packet", at)
	}
	t.Logf("low TTL part %d bytes, then %d bytes starting with the decoy, its name at byte %d", len(first), len(second), bytes.Index(second, []byte(name)))
}

func suiteCount(hello []byte) int {
	at := 43 + 1 + int(hello[43])
	return (int(hello[at])<<8 | int(hello[at+1])) / 2
}

func TestEmbedDecoyHandshake(t *testing.T) {
	c, _ := cert.MustGenerate(nil, cert.DNSNames("real.example"))
	pair, err := gotls.X509KeyPair(c.ToPEM())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := gotls.Listen("tcp", "127.0.0.1:0", &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	seen := make(chan string, 8)
	go func() {
		for {
			s, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer s.Close()
				_ = s.SetDeadline(time.Now().Add(5 * time.Second))
				if err := s.(*gotls.Conn).Handshake(); err != nil {
					seen <- "error: " + err.Error()
					return
				}
				state := s.(*gotls.Conn).ConnectionState()
				seen <- state.ServerName + " " + state.NegotiatedProtocol
			}()
		}
	}()
	for _, fp := range []string{"chrome", "firefox", "safari", "ios", "edge", "randomized"} {
		log := embedHandshake(t, ln.Addr().String(), "real.example", "embed.auto.decoy.example", tls.GetFingerprint(fp), true)
		if got := <-seen; got != "real.example h2" {
			t.Fatalf("%s: server saw %q", fp, got)
		}
		checkEmbedWrites(t, log, "decoy.example", "real.example")
		if a, b := suiteCount(log.writes[0]), suiteCount(log.writes[1]); a != b && fp != "randomized" {
			t.Errorf("%s: the decoy has %d cipher suites, the real hello %d: not the same fingerprint", fp, b, a)
		}
	}

	for _, spec := range []string{"embed.auto.decoy.example"} {
		websocketCase(t, ln.Addr().String(), spec)
		if got := <-seen; got != "real.example http/1.1" {
			t.Fatalf("%s websocket handshake: server saw %q", spec, got)
		}
	}
}

func websocketCase(t *testing.T, addr, spec string) {
	t.Helper()
	opt, _ := decoy.Parse(spec)
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	log := &writeLog{TCPConn: raw.(*net.TCPConn)}
	conn, err := internet.NewEmbedConn(context.Background(), log, opt)
	if err != nil {
		t.Fatal(err)
	}
	u := tls.UClient(conn, &gotls.Config{ServerName: "real.example", InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}, tls.GetFingerprint("chrome")).(*tls.UConn)
	if err := u.WebsocketHandshakeContext(context.Background()); err != nil {
		t.Fatal(spec, ": ", err)
	}
}

type cutConn struct {
	net.Conn
	done bool
}

func (c *cutConn) Write(p []byte) (int, error) {
	if c.done {
		return c.Conn.Write(p)
	}
	c.done = true
	if split := decoy.SplitName(p); split != nil {
		if _, err := c.Conn.Write(split); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func TestEmbedDecoyLive(t *testing.T) {
	addr := os.Getenv("XRAY_EMBED_LIVE")
	if addr == "" {
		t.Skip("set XRAY_EMBED_LIVE=ip:443,servername, XRAY_EMBED_SPEC for another method and, for a transfer, XRAY_EMBED_MB and XRAY_EMBED_DIR=up|down")
	}
	hostport, name, _ := strings.Cut(addr, ",")
	spec := os.Getenv("XRAY_EMBED_SPEC")
	if spec == "" {
		spec = "embed.auto.chatgpt.com"
	}
	opt, ok := decoy.Parse(spec)
	if !ok && spec != "plain" && spec != "cut" {
		t.Fatal("parse ", spec)
	}
	fp := os.Getenv("XRAY_EMBED_FP")
	if fp == "" {
		fp = "chrome"
	}
	dialer := net.Dialer{Timeout: 8 * time.Second}
	if port, _ := strconv.Atoi(os.Getenv("XRAY_EMBED_LPORT")); port > 0 {
		dialer.LocalAddr = &net.TCPAddr{Port: port}
	}
	raw, err := dialer.Dial("tcp4", hostport)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	wait := 15 * time.Second
	if v, _ := strconv.Atoi(os.Getenv("XRAY_EMBED_WAIT")); v > 0 {
		wait = time.Duration(v) * time.Second
	}
	log := &writeLog{TCPConn: raw.(*net.TCPConn)}
	var conn net.Conn = log
	switch spec {
	case "plain":
	case "cut":
		conn = &cutConn{Conn: log}
	default:
		if conn, err = internet.NewEmbedConn(context.Background(), log, opt); err != nil {
			t.Fatal(err)
		}
	}
	u := tls.UClient(conn, &gotls.Config{ServerName: name, NextProtos: []string{"http/1.1"}}, tls.GetFingerprint(fp)).(*tls.UConn)
	_ = u.SetDeadline(time.Now().Add(wait))
	start := time.Now()
	herr := u.WebsocketHandshakeContext(context.Background())
	half := []byte(name[:len(name)/2])
	for i, w := range log.writes[:min(len(log.writes), 2)] {
		t.Logf("%s %s: write %d is %d bytes, whole real name at %d, its first half at %d", spec, fp, i+1, len(w), bytes.Index(w, []byte(name)), bytes.Index(w, half))
	}
	if herr != nil {
		t.Fatalf("handshake failed after %d ms: %v", time.Since(start).Milliseconds(), herr)
	}
	t.Logf("handshake done in %d ms", time.Since(start).Milliseconds())
	if reqs, _ := strconv.Atoi(os.Getenv("XRAY_EMBED_REQS")); reqs > 0 {
		r := bufio.NewReader(u)
		for i := 1; i <= reqs; i++ {
			_ = u.SetDeadline(time.Now().Add(10 * time.Second))
			fmt.Fprintf(u, "GET /cdn-cgi/trace HTTP/1.1\r\nHost: %s\r\n\r\n", name)
			status, err := r.ReadString('\n')
			size := 0
			for err == nil {
				var line string
				if line, err = r.ReadString('\n'); len(line) <= 2 {
					break
				}
				if v, ok := strings.CutPrefix(strings.ToLower(line), "content-length:"); ok {
					size, _ = strconv.Atoi(strings.TrimSpace(v))
				}
			}
			if err == nil {
				_, err = io.CopyN(io.Discard, r, int64(size))
			}
			if err != nil {
				t.Fatalf("cut at request %d of %d after %.1f s: %v", i, reqs, time.Since(start).Seconds(), err)
			}
			if i == 1 || i == reqs {
				t.Logf("request %d: %q, %d byte body", i, strings.TrimSpace(status), size)
			}
		}
		t.Logf("%d of %d requests answered on one connection", reqs, reqs)
	}
	_ = u.SetDeadline(time.Now().Add(60 * time.Second))
	mb, _ := strconv.ParseFloat(os.Getenv("XRAY_EMBED_MB"), 64)
	if mb == 0 {
		return
	}
	n := int(mb * 1e6)
	start = time.Now()
	if os.Getenv("XRAY_EMBED_DIR") == "up" {
		fmt.Fprintf(u, "POST /__up HTTP/1.1\r\nHost: %s\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", name, n)
		if _, err := u.Write(make([]byte, n)); err != nil {
			t.Fatalf("upload failed after %.1f s: %v", time.Since(start).Seconds(), err)
		}
		status, err := bufio.NewReader(u).ReadString('\n')
		if err != nil {
			t.Fatalf("no answer after %.1f s: %v", time.Since(start).Seconds(), err)
		}
		d := time.Since(start).Seconds()
		t.Logf("upload %.1f MB in %.1f s = %.2f MB/s, answer %q", mb, d, mb/d, strings.TrimSpace(status))
		return
	}
	fmt.Fprintf(u, "GET /__down?bytes=%d HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", n, name)
	got, err := io.Copy(io.Discard, u)
	d := time.Since(start).Seconds()
	t.Logf("download %.2f MB of %.1f in %.1f s = %.2f MB/s (read ended: %v)", float64(got)/1e6, mb, d, float64(got)/1e6/d, err)
	if got < int64(n) {
		t.Fatal("download incomplete")
	}
}

func TestEmbedDecoyRetry(t *testing.T) {
	c, _ := cert.MustGenerate(nil, cert.DNSNames("real.example"))
	pair, err := gotls.X509KeyPair(c.ToPEM())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := gotls.Listen("tcp", "127.0.0.1:0", &gotls.Config{Certificates: []gotls.Certificate{pair}, CurvePreferences: []gotls.CurveID{gotls.CurveP256}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			s, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer s.Close()
				_ = s.SetDeadline(time.Now().Add(5 * time.Second))
				_ = s.(*gotls.Conn).Handshake()
			}()
		}
	}()
	for _, fp := range []string{"chrome", "ios"} {
		log := embedHandshake(t, ln.Addr().String(), "real.example", "embed.auto.decoy.example", tls.GetFingerprint(fp), true)
		hellos := 0
		for i, w := range log.writes {
			if bytes.Contains(w, []byte("real.example")) {
				t.Errorf("%s: write %d (%d bytes) carries the real name whole", fp, i+1, len(w))
			}
			if bytes.Contains(w, []byte("decoy.example")) {
				hellos++
			}
		}
		if hellos != 2 {
			t.Fatalf("%s: want a retried ClientHello, saw the decoy in %d writes", fp, hellos)
		}
	}
}

type helloTaker struct {
	net.Conn
	hello func(name string, below int) []byte
}

func (h *helloTaker) SetDecoyHello(f func(name string, below int) []byte) { h.hello = f }

func TestDecoyHelloFollowsFingerprint(t *testing.T) {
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
			t.Fatal(fp, ": the decoy is not this fingerprint's ClientHello for chatgpt.com")
		}
		if taker.hello("chatgpt.com", 10) != nil {
			t.Fatal(fp, ": a decoy that does not fit was returned")
		}
	}
	taker := &helloTaker{}
	tls.UClient(taker, &gotls.Config{ServerName: "real.example"}, &utls.HelloGolang)
	if taker.hello != nil {
		t.Fatal("golang: a uTLS decoy offered without a uTLS fingerprint")
	}
}
