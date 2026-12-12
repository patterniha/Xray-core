//go:build linux

package internet

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

// On loopback nothing drops the decoy, so the server reads its name: that shows the dialer
// put the decoy ahead of the real ClientHello.
func TestDialModeFakeSniSendsTheDecoyFirst(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	names := make(chan string, 1)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		names <- h.ServerName
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	conn, err := DialSystem(context.Background(), net.TCPDestination(net.IPAddress(addr.IP), net.Port(addr.Port)), &SocketConfig{DialMode: "Decoy222.5.decoy.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := tls.Client(conn, &tls.Config{ServerName: "real.example.org", InsecureSkipVerify: true})
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_ = c.Handshake()
	select {
	case got := <-names:
		if got != "decoy.example.com" {
			t.Fatalf("the server read %q first, want the decoy name", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the server saw no ClientHello")
	}
}
