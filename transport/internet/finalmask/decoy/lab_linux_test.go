//go:build linux

package decoy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"golang.org/x/sys/unix"
)

// Path: client, middlebox, r2, r3, server. The middlebox lets a flow through for good once
// it shows the allowed name and resets one that shows the blocked name. Root only.
const (
	labBlocked = "blocked-site.example.org"
	labAllowed = "allowed.example.com"
	labServer  = "10.77.4.2"
	labPrefix  = "xdecoy"
)

var labNamespaces = []string{"c", "m", "r2", "r3", "s"}

func labRun(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func labNS(t *testing.T, ns string, args ...string) string {
	return labRun(t, append([]string{"ip", "netns", "exec", labPrefix + ns}, args...)...)
}

func labTeardown() {
	for _, ns := range labNamespaces {
		_ = exec.Command("ip", "netns", "del", labPrefix+ns).Run()
	}
}

func labSetup(t *testing.T) {
	labTeardown()
	t.Cleanup(labTeardown)
	for _, ns := range labNamespaces {
		labRun(t, "ip", "netns", "add", labPrefix+ns)
		labNS(t, ns, "ip", "link", "set", "lo", "up")
	}
	link := func(a, b string, n int) {
		ia, ib := fmt.Sprintf("%s%s%d", labPrefix, a, n), fmt.Sprintf("%s%s%d", labPrefix, b, n)
		labRun(t, "ip", "link", "add", ia, "netns", labPrefix+a, "type", "veth", "peer", "name", ib, "netns", labPrefix+b)
		labNS(t, a, "ip", "addr", "add", fmt.Sprintf("10.77.%d.2/24", n), "dev", ia)
		labNS(t, b, "ip", "addr", "add", fmt.Sprintf("10.77.%d.1/24", n), "dev", ib)
		labNS(t, a, "ip", "link", "set", ia, "up")
		labNS(t, b, "ip", "link", "set", ib, "up")
	}
	link("c", "m", 1)
	link("m", "r2", 2)
	link("r2", "r3", 3)
	link("s", "r3", 4)
	labNS(t, "c", "ip", "route", "add", "default", "via", "10.77.1.1")
	labNS(t, "m", "ip", "route", "add", "default", "via", "10.77.2.1")
	labNS(t, "r2", "ip", "route", "add", "10.77.1.0/24", "via", "10.77.2.2")
	labNS(t, "r2", "ip", "route", "add", "default", "via", "10.77.3.1")
	labNS(t, "r3", "ip", "route", "add", "default", "via", "10.77.3.2")
	labNS(t, "s", "ip", "route", "add", "default", "via", "10.77.4.1")
	for _, ns := range []string{"m", "r2", "r3"} {
		labNS(t, ns, "sysctl", "-qw", "net.ipv4.ip_forward=1")
	}
	ipt := func(ns string, rule ...string) { labNS(t, ns, append([]string{"iptables"}, rule...)...) }
	ipt("m", "-A", "FORWARD", "-m", "connmark", "--mark", "1", "-j", "ACCEPT")
	ipt("m", "-A", "FORWARD", "-p", "tcp", "--dport", "443", "-m", "string", "--string", labAllowed, "--algo", "bm", "-j", "CONNMARK", "--set-mark", "1")
	ipt("m", "-A", "FORWARD", "-p", "tcp", "--dport", "443", "-m", "string", "--string", labBlocked, "--algo", "bm", "-j", "REJECT", "--reject-with", "tcp-reset")
	ipt("r2", "-A", "FORWARD", "-m", "u32", "--u32", "0>>24&0xF=6:15", "-j", "DROP")
}

func labAllowedSeen(t *testing.T) int {
	out := labNS(t, "m", "iptables", "-nvxL", "FORWARD")
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "CONNMARK") {
			var n int
			fmt.Sscan(strings.Fields(line)[0], &n)
			return n
		}
	}
	return 0
}

func labSelf(ns string, env ...string) *exec.Cmd {
	cmd := exec.Command("ip", "netns", "exec", labPrefix+ns, os.Args[0], "-test.run=^TestDecoyLabRole$", "-test.v")
	cmd.Env = append(os.Environ(), env...)
	return cmd
}

func TestDecoyLab(t *testing.T) {
	if os.Getenv("XRAY_DECOY_LAB") != "1" {
		t.Skip("set XRAY_DECOY_LAB=1 (root, iproute2, iptables) to run the namespace lab")
	}
	labSetup(t)
	server := labSelf("s", "XRAY_DECOY_LAB_ROLE=server")
	out, err := server.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Process.Kill()
	names := make(chan string, 16)
	go func() {
		scanner := bufio.NewScanner(out)
		for scanner.Scan() {
			if name, ok := strings.CutPrefix(scanner.Text(), "SNI "); ok {
				names <- name
			}
		}
	}()
	time.Sleep(500 * time.Millisecond)

	noMemfd := "0"
	client := func(dialMode string) (string, error) {
		cmd := labSelf("c", "XRAY_DECOY_LAB_ROLE=client", "XRAY_DECOY_LAB_MODE="+dialMode, "XRAY_DECOY_LAB_NOMEMFD="+noMemfd)
		b, err := cmd.CombinedOutput()
		if err != nil {
			return string(b), err
		}
		if !strings.Contains(string(b), "HANDSHAKE OK") {
			return string(b), fmt.Errorf("no handshake")
		}
		return string(b), nil
	}
	expectSNI := func(want string) {
		t.Helper()
		select {
		case got := <-names:
			if got != want {
				t.Fatalf("server got SNI %q, want %q", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("server saw no ClientHello")
		}
	}
	drain := func() {
		for {
			select {
			case <-names:
			default:
				return
			}
		}
	}

	if b, err := client(""); err == nil {
		t.Fatalf("without decoy the middlebox must reset the connection:\n%s", b)
	}
	drain()

	for _, noMemfd = range []string{"0", "1"} {
		for _, mode := range []string{
			`{"method":0,"sni":"` + labAllowed + `","drop":1,"ttl":2}`,
			`{"method":1,"sni":"` + labAllowed + `","drop":1,"ttl":2}`,
			`{"method":2,"sni":"` + labAllowed + `","drop":1,"ttl":2}`,
			`{"method":3,"sni":"` + labAllowed + `","drop":1,"ttl":2}`,
			`{"method":1,"sni":"` + labAllowed + `","drop":2}`,
			`{"method":1,"sni":"` + labAllowed + `"}`,
		} {
			before := labAllowedSeen(t)
			b, err := client(mode)
			if err != nil {
				t.Fatalf("%s (no memfd %s): %v\n%s", mode, noMemfd, err, b)
			}
			if want := fmt.Sprint("vmsplice ", noMemfd == "1"); !strings.Contains(b, want) {
				t.Fatalf("%s: want %q in\n%s", mode, want, b)
			}
			expectSNI(labBlocked)
			if labAllowedSeen(t) <= before {
				t.Fatalf("%s (no memfd %s): the middlebox never saw the decoy", mode, noMemfd)
			}
			drain()
		}
	}
}

func TestDecoyLabRole(t *testing.T) {
	switch os.Getenv("XRAY_DECOY_LAB_ROLE") {
	case "server":
		labServe(t)
	case "client":
		labClient(t, os.Getenv("XRAY_DECOY_LAB_MODE"))
	default:
		t.Skip("only run by TestDecoyLab")
	}
}

func labServe(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	config := &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		fmt.Printf("SNI %s\n", h.ServerName)
		return &cert, nil
	}}
	ln, err := tls.Listen("tcp", labServer+":443", config)
	if err != nil {
		t.Fatal(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.(*tls.Conn).Handshake()
			_, _ = io.WriteString(c, "hello\n")
		}()
	}
}

func labClient(t *testing.T, dialMode string) {
	if os.Getenv("XRAY_DECOY_LAB_NOMEMFD") == "1" {
		decoyMemfdCreate = func(string, int) (int, error) { return -1, unix.EPERM }
	}
	dest := net.TCPDestination(net.ParseAddress(labServer), 443)
	dialTCP := func(ctx context.Context, dest net.Destination) (net.Conn, error) {
		return internet.DialSystem(ctx, dest, nil)
	}
	var masks []finalmask.TCPMask
	if dialMode != "" {
		var config Config
		if err := json.Unmarshal([]byte(dialMode), &config); err != nil {
			t.Fatal(err)
		}
		masks = append(masks, &config)
	}
	conn, err := finalmask.NewFinalMask(masks, nil, dialTCP, nil, nil, nil).DialTCP(context.Background(), dest)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := tls.Client(conn, &tls.Config{ServerName: labBlocked, InsecureSkipVerify: true})
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "hello\n" {
		t.Fatalf("read %q: %v", line, err)
	}
	fmt.Println("HANDSHAKE OK, vmsplice", decoyNoMemfd.Load())
}
