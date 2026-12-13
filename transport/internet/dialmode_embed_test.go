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
	conn, err := internet.NewEmbedConn(log, opt)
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
	t.Logf("low TTL part %d bytes, then %d bytes starting with the decoy", len(first), len(second))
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
	}

	opt, _ := decoy.Parse("embed.auto.decoy.example")
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	conn, err := internet.NewEmbedConn(raw, opt)
	if err != nil {
		t.Fatal(err)
	}
	u := tls.UClient(conn, &gotls.Config{ServerName: "real.example", InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}, tls.GetFingerprint("chrome")).(*tls.UConn)
	if err := u.WebsocketHandshakeContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := <-seen; got != "real.example http/1.1" {
		t.Fatalf("websocket handshake: server saw %q", got)
	}
}

func TestEmbedDecoyLive(t *testing.T) {
	addr := os.Getenv("XRAY_EMBED_LIVE")
	if addr == "" {
		t.Skip("set XRAY_EMBED_LIVE=ip:443,servername and, for a transfer, XRAY_EMBED_MB and XRAY_EMBED_DIR=up|down")
	}
	hostport, name, _ := strings.Cut(addr, ",")
	opt, _ := decoy.Parse("embed.auto.chatgpt.com")
	raw, err := net.DialTimeout("tcp", hostport, 8*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	log := &writeLog{TCPConn: raw.(*net.TCPConn)}
	conn, err := internet.NewEmbedConn(log, opt)
	if err != nil {
		t.Fatal(err)
	}
	u := tls.UClient(conn, &gotls.Config{ServerName: name, NextProtos: []string{"http/1.1"}}, tls.GetFingerprint("chrome")).(*tls.UConn)
	_ = u.SetDeadline(time.Now().Add(60 * time.Second))
	start := time.Now()
	if err := u.WebsocketHandshakeContext(context.Background()); err != nil {
		t.Fatal("handshake: ", err)
	}
	checkEmbedWrites(t, &writeLog{writes: log.writes[:2]}, "chatgpt.com", name)
	t.Logf("handshake done in %d ms, real name cut at byte %d of the ClientHello", time.Since(start).Milliseconds(), bytes.Index(log.writes[0], []byte(name[:len(name)/2])))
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
