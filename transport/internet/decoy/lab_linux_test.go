//go:build linux

package decoy

import (
	"bufio"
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
	gonet "net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Path: client, middlebox, r2, r3, server. The middlebox lets a flow through for good once
// it shows the allowed name and resets one that shows the blocked name. Root only.
const (
	labBlocked = "blocked-site.example.org"
	labAllowed = "allowed.example.com"
	labServer  = "10.77.4.2"
	labServer6 = "fd77:4::2"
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

func labHasIPv6() bool {
	_, err := os.Stat("/proc/sys/net/ipv6")
	return err == nil
}

func labSetup(t *testing.T) {
	v6 := labHasIPv6()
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
		if v6 {
			labNS(t, a, "ip", "addr", "add", fmt.Sprintf("fd77:%d::2/64", n), "dev", ia, "nodad")
			labNS(t, b, "ip", "addr", "add", fmt.Sprintf("fd77:%d::1/64", n), "dev", ib, "nodad")
		}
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
	families := []string{"iptables"}
	if v6 {
		families = append(families, "ip6tables")
		labNS(t, "c", "ip", "-6", "route", "add", "default", "via", "fd77:1::1")
		labNS(t, "m", "ip", "-6", "route", "add", "default", "via", "fd77:2::1")
		labNS(t, "r2", "ip", "-6", "route", "add", "fd77:1::/64", "via", "fd77:2::2")
		labNS(t, "r2", "ip", "-6", "route", "add", "default", "via", "fd77:3::1")
		labNS(t, "r3", "ip", "-6", "route", "add", "default", "via", "fd77:3::2")
		labNS(t, "s", "ip", "-6", "route", "add", "default", "via", "fd77:4::1")
	}
	for _, ns := range []string{"m", "r2", "r3"} {
		labNS(t, ns, "sysctl", "-qw", "net.ipv4.ip_forward=1")
		if v6 {
			labNS(t, ns, "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
		}
	}
	for _, ipt := range families {
		rule := func(ns string, args ...string) { labNS(t, ns, append([]string{ipt}, args...)...) }
		rule("m", "-A", "FORWARD", "-m", "connmark", "--mark", "1", "-j", "ACCEPT")
		rule("m", "-A", "FORWARD", "-p", "tcp", "--dport", "443", "-m", "string", "--string", labAllowed, "--algo", "bm", "-j", "CONNMARK", "--set-mark", "1")
		rule("m", "-A", "FORWARD", "-p", "tcp", "--dport", "443", "-m", "string", "--string", labBlocked, "--algo", "bm", "-j", "REJECT", "--reject-with", "tcp-reset")
	}
	labNS(t, "r2", "iptables", "-A", "FORWARD", "-m", "u32", "--u32", "0>>24&0xF=6:15", "-j", "DROP")
}

func labAllowedSeen(t *testing.T) int {
	total := 0
	families := []string{"iptables"}
	if labHasIPv6() {
		families = append(families, "ip6tables")
	}
	for _, ipt := range families {
		for _, line := range strings.Split(labNS(t, "m", ipt, "-nvxL", "FORWARD"), "\n") {
			if strings.Contains(line, "CONNMARK") {
				var n int
				fmt.Sscan(strings.Fields(line)[0], &n)
				total += n
			}
		}
	}
	return total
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

	client := func(mode, addr, noMemfd string, conns int) (string, error) {
		cmd := labSelf("c", "XRAY_DECOY_LAB_ROLE=client", "XRAY_DECOY_LAB_MODE="+mode, "XRAY_DECOY_LAB_ADDR="+addr, "XRAY_DECOY_LAB_NOMEMFD="+noMemfd, fmt.Sprint("XRAY_DECOY_LAB_CONNS=", conns))
		b, err := cmd.CombinedOutput()
		if err == nil && strings.Count(string(b), "HANDSHAKE OK") != conns {
			err = fmt.Errorf("not every handshake completed")
		}
		return string(b), err
	}
	expectSNI := func(want string, n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			select {
			case got := <-names:
				if got != want {
					t.Fatalf("server got SNI %q, want %q", got, want)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("server saw no ClientHello")
			}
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

	addrs := []string{labServer}
	if labHasIPv6() {
		addrs = append(addrs, labServer6)
	} else {
		t.Log("no IPv6 in this kernel, IPv6 cases skipped")
	}
	for _, addr := range addrs {
		if b, err := client("", addr, "0", 1); err == nil {
			t.Fatalf("%s without decoy the middlebox must reset the connection:\n%s", addr, b)
		}
	}
	drain()

	sni := `"sni":"` + labAllowed + `"`
	type scenario struct {
		mode, addr, noMemfd string
		conns               int
		setup, undo         []string
	}
	var scenarios []scenario
	for _, noMemfd := range []string{"0", "1"} {
		for _, mode := range []string{
			`{"method":0,` + sni + `,"drop":1,"ttl":2}`,
			`{"method":1,` + sni + `,"drop":1,"ttl":2}`,
			`{"method":2,` + sni + `,"drop":1,"ttl":2}`,
			`{"method":3,` + sni + `,"drop":1,"ttl":2}`,
			`{"method":0,` + sni + `,"drop":2}`,
			`{"method":0,` + sni + `,"drop":3}`,
		} {
			scenarios = append(scenarios, scenario{mode: mode, addr: labServer, noMemfd: noMemfd, conns: 1})
		}
	}
	scenarios = append(scenarios,
		scenario{mode: `{` + sni + `}`, addr: labServer, conns: 6},
		scenario{mode: `{"method":3,` + sni + `,"noop_fallback":true}`, addr: labServer, conns: 3},
		scenario{mode: `{"method":4,` + sni + `,"drop":1,"ttl":2}`, addr: labServer, conns: 2},
		scenario{mode: `{"method":0,` + sni + `,"drop":1,"ttl":2}`, addr: labServer6, conns: 1},
		scenario{mode: `{"method":1,` + sni + `,"drop":3}`, addr: labServer6, conns: 1},
		scenario{mode: `{` + sni + `}`, addr: labServer6, conns: 6},
	)
	tbf := []string{"tc", "qdisc", "add", "dev", labPrefix + "c1", "root", "tbf", "rate", "200kbit", "burst", "1600", "latency", "2s"}
	untbf := []string{"tc", "qdisc", "del", "dev", labPrefix + "c1", "root"}
	for _, mode := range []string{`{"method":0,` + sni + `,"drop":1,"ttl":2}`, `{"method":0,` + sni + `,"drop":3}`, `{` + sni + `}`} {
		scenarios = append(scenarios, scenario{mode: mode, addr: labServer, conns: 3, setup: tbf, undo: untbf})
	}

	for _, sc := range scenarios {
		if sc.addr == labServer6 && !labHasIPv6() {
			continue
		}
		if sc.noMemfd == "" {
			sc.noMemfd = "0"
		}
		name := fmt.Sprintf("%s to %s, no memfd %s, queued %v", sc.mode, sc.addr, sc.noMemfd, sc.setup != nil)
		if sc.setup != nil {
			labNS(t, "c", sc.setup...)
		}
		before := labAllowedSeen(t)
		b, err := client(sc.mode, sc.addr, sc.noMemfd, sc.conns)
		if sc.undo != nil {
			labNS(t, "c", sc.undo...)
		}
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, b)
		}
		if want := fmt.Sprint("vmsplice ", sc.noMemfd == "1"); !strings.Contains(b, want) {
			t.Fatalf("%s: want %q in\n%s", name, want, b)
		}
		// auto: the server is 4 hops away, the middlebox 1, so the decoy goes with TTL 2
		if !strings.Contains(sc.mode, "drop") {
			if !strings.Contains(b, "server hop 4 ") || !strings.Contains(b, "sent with TTL 2") {
				t.Fatalf("%s: want the measured hop 4 and TTL 2 in\n%s", name, b)
			}
			_, hop, _ := strings.Cut(b, "Decoy222: server hop")
			hop, _, _ = strings.Cut(hop, "\n")
			t.Log(name, ": server hop", hop)
		}
		expectSNI(labBlocked, sc.conns)
		if seen := labAllowedSeen(t) - before; seen < sc.conns {
			t.Fatalf("%s: the middlebox saw the decoy on %d of %d connections", name, seen, sc.conns)
		}
		drain()
	}

	b, _ := client(`{"method":0,`+sni+`,"drop":1,"ttl":10}`, labServer, "0", 1)
	expectSNI(labAllowed, 1)
	if !strings.Contains(b, "reached") {
		t.Fatalf("a decoy with a TTL past the server must be reported as reached:\n%s", b)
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
	if labHasIPv6() {
		ln6, err := tls.Listen("tcp", "["+labServer6+"]:443", config)
		if err != nil {
			t.Fatal(err)
		}
		go labAccept(ln6)
	}
	ln, err := tls.Listen("tcp", labServer+":443", config)
	if err != nil {
		t.Fatal(err)
	}
	labAccept(ln)
}

func labAccept(ln gonet.Listener) {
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
	// the engine's options, as the scenarios of TestDecoyLab write them
	var mode struct {
		Method, Drop, TTL int
		SNI               string
		NoopFallback      bool `json:"noop_fallback"`
	}
	if dialMode != "" {
		if err := json.Unmarshal([]byte(dialMode), &mode); err != nil {
			t.Fatal(err)
		}
	}
	opt := &decoyOption{method: decoyMethod(mode.Method), decoy: mode.SNI, mode: dropMode(mode.Drop), ttl: mode.TTL, noopFallback: mode.NoopFallback}
	if opt.method == decoyHex {
		opt.raw, _ = freshHello(mode.SNI)
	}
	conns, _ := strconv.Atoi(os.Getenv("XRAY_DECOY_LAB_CONNS"))
	for i := 0; i < max(conns, 1); i++ {
		conn, err := gonet.Dial("tcp", gonet.JoinHostPort(os.Getenv("XRAY_DECOY_LAB_ADDR"), "443"))
		if err != nil {
			t.Fatal(err)
		}
		if dialMode != "" {
			if conn, err = newDecoyConn(conn, opt); err != nil {
				t.Fatal(err)
			}
		}
		c := tls.Client(conn, &tls.Config{ServerName: labBlocked, InsecureSkipVerify: true})
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if err := c.Handshake(); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || line != "hello\n" {
			t.Fatalf("read %q: %v", line, err)
		}
		conn.Close()
		fmt.Println("HANDSHAKE OK, vmsplice", decoyNoMemfd.Load())
	}
}
