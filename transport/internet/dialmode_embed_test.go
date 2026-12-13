//go:build unix || windows

package internet_test

import (
	"bytes"
	"context"
	gotls "crypto/tls"
	"net"
	"os"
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

func checkEmbedWrites(t *testing.T, log *writeLog, name string) {
	t.Helper()
	if len(log.writes) < 2 {
		t.Fatal("want the ClientHello in two writes, got ", len(log.writes))
	}
	first, second := log.writes[0], log.writes[1]
	if bytes.Contains(first, []byte(name)) {
		t.Error("the decoy name is in the low TTL part")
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
		checkEmbedWrites(t, log, "decoy.example")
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
		t.Skip("set XRAY_EMBED_LIVE=ip:443,servername")
	}
	hostport, name, _ := bytes.Cut([]byte(addr), []byte(","))
	log := embedHandshake(t, string(hostport), string(name), "embed.auto.chatgpt.com", tls.GetFingerprint("chrome"), false)
	checkEmbedWrites(t, log, "chatgpt.com")
	t.Logf("handshake done, real name at byte %d of the ClientHello", bytes.Index(log.writes[0], name))
}
