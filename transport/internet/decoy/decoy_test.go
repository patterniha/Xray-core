package decoy

import (
	"bytes"
	"strings"
	"testing"
)

func hello(t *testing.T, name string) []byte {
	t.Helper()
	h, err := smallHello(name)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func nameOf(t *testing.T, b []byte) string {
	t.Helper()
	s, e, ok := sniSpan(b)
	if !ok {
		t.Fatalf("no server name in % x", b)
	}
	return string(b[s:e])
}

func wellFormed(t *testing.T, b []byte) {
	t.Helper()
	if len(b) != tlsRecordEnd(b) || tlsHelloEnd(b) != len(b) {
		t.Fatalf("record or handshake length off: len %d, record end %d, hello end %d", len(b), tlsRecordEnd(b), tlsHelloEnd(b))
	}
	p, end := helloExtensions(b)
	if end != len(b) {
		t.Fatalf("extensions end at %d, record at %d", end, len(b))
	}
	if _, stopped := extensionTypes(b, p, end); stopped != end {
		t.Fatalf("extensions walk stops at %d, want %d", stopped, end)
	}
}

func reassemble(t *testing.T, b []byte) []byte {
	t.Helper()
	var body []byte
	for len(b) > 0 {
		if len(b) < tlsRecordHeader || len(b) < tlsRecordEnd(b) {
			t.Fatalf("truncated record")
		}
		body = append(body, b[tlsRecordHeader:tlsRecordEnd(b)]...)
		b = b[tlsRecordEnd(b):]
	}
	return body
}

func TestSniSpan(t *testing.T) {
	h := hello(t, "blocked.example.org")
	if got := nameOf(t, h); got != "blocked.example.org" {
		t.Fatalf("got %q", got)
	}
	for _, b := range [][]byte{nil, {0x16}, h[:20], h[:60], []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), bytes.Repeat([]byte{0x16, 1}, 40)} {
		if _, _, ok := sniSpan(b); ok {
			t.Errorf("found a name in % x", b)
		}
	}
}

func TestFakeSNIDecoyLengths(t *testing.T) {
	real := "blocked-site.example.org"
	h := hello(t, real)
	start, end, _ := sniSpan(h)
	for _, decoy := range []string{
		"whitelist-ok.example.org", "a-much-longer-whitelisted.example.org",
		"blocked-site.example.or", "blocked-site.example.o", "blocked-site.example.", "w.com",
	} {
		d, err := fakeSNIDecoy(h, start, end, decoy)
		if err != nil {
			t.Fatalf("%s: %v", decoy, err)
		}
		if len(d) != end {
			t.Fatalf("%s: decoy has %d bytes, want %d", decoy, len(d), end)
		}
		if got := nameOf(t, d); got != decoy {
			t.Fatalf("decoy names %q, want %q", got, decoy)
		}
	}
	if _, err := fakeSNIDecoy(h, start, end, strings.Repeat("x", len(real)+33)); err == nil {
		t.Fatal("a decoy name longer than the session id can absorb must fail")
	}
}

func TestHostDecoy(t *testing.T) {
	for n := 1; n < 254; n++ {
		d := hostDecoy(n, "example.com")
		if len(d) != n {
			t.Fatalf("n %d: got %d bytes", n, len(d))
		}
		if n == 11 && string(d) != "example.com" {
			t.Fatalf("same length must be the name itself, got %q", d)
		}
		if n >= 13 && n <= 75 && !bytes.HasSuffix(d, []byte(".example.com")) {
			t.Fatalf("n %d: want a subdomain, got %q", n, d)
		}
		for _, label := range bytes.Split(d, []byte(".")) {
			if len(label) > 63 {
				t.Fatalf("n %d: label of %d bytes in %q", n, len(label), d)
			}
		}
	}
}

func TestTLSRecordSplit(t *testing.T) {
	h := hello(t, "blocked.example.org")
	framed := tlsRecordSplit(h, 50, 100)
	if !bytes.Equal(reassemble(t, framed), h[tlsRecordHeader:]) {
		t.Fatal("records don't reassemble to the original body")
	}
	for _, cuts := range [][]int{{0}, {5}, {len(h)}, {60, 50}} {
		if tlsRecordSplit(h, cuts...) != nil {
			t.Errorf("cuts %v must be refused", cuts)
		}
	}
}

func TestBuildDecoyPlan(t *testing.T) {
	real := "blocked-site.example.org"
	h := hello(t, real)
	appData := append(append([]byte{}, h...), 0x17, 3, 3, 0, 2, 'h', 'i')
	for _, method := range []decoyMethod{decoyName, decoySNI, decoyRecord, decoyHello} {
		for _, decoy := range []string{"ok.example.com", "a.very.long.whitelisted.name.example.com"} {
			o := &decoyOption{method: method, decoy: decoy}
			plan, ok, err := buildDecoyPlan(appData, o)
			if err != nil || !ok {
				t.Fatalf("method %d: ok %v err %v", method, ok, err)
			}
			if len(plan.real) != len(plan.decoy) || len(plan.real) == 0 {
				t.Fatalf("method %d (%s): real %d bytes, decoy %d", method, plan.how, len(plan.real), len(plan.decoy))
			}
			stream := append(append(append([]byte{}, plan.pre...), plan.real...), plan.tail...)
			if !bytes.Equal(reassemble(t, stream), reassemble(t, appData)) {
				t.Fatalf("method %d (%s): the real stream changed", method, plan.how)
			}
			seen := append(append(append([]byte{}, plan.pre...), plan.decoy...), plan.tail...)
			if got := nameOf(t, seen); got == real {
				t.Fatalf("method %d (%s): the middlebox still reads the real name", method, plan.how)
			}
			switch plan.how {
			case "record", "hello":
				wellFormed(t, plan.decoy)
				if sid := helloSessionID(plan.decoy); plan.how == "hello" && (sid == nil || bytes.Equal(sid, helloSessionID(appData))) {
					t.Fatal("hello: Read tells the decoy from the real ClientHello by its own session ID")
				}
				if nameOf(t, plan.decoy) != decoy {
					t.Fatalf("%s: decoy names %q", plan.how, nameOf(t, plan.decoy))
				}
			case "sni":
				if nameOf(t, plan.decoy) != decoy {
					t.Fatalf("sni: decoy names %q", nameOf(t, plan.decoy))
				}
			}
		}
	}
	if _, ok, err := buildDecoyPlan([]byte("GET / HTTP/1.1\r\n\r\n"), &decoyOption{method: decoySNI, decoy: "a.com"}); ok || err != nil {
		t.Fatal("data without a server name must go out unchanged")
	}
}

func TestDecoyHelloIsFreshPerConnection(t *testing.T) {
	a, err := freshHello("fresh.example.com")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := freshHello("fresh.example.com")
	wellFormed(t, a)
	wellFormed(t, b)
	if nameOf(t, a) != "fresh.example.com" || len(a) != len(b) {
		t.Fatalf("name %q, lengths %d and %d", nameOf(t, a), len(a), len(b))
	}
	random := func(h []byte) []byte { return h[tlsRecordHeader+tlsHandshakeHeader+2 : tlsSessionIDAt] }
	if bytes.Equal(random(a), random(b)) || bytes.Equal(helloSessionID(a), helloSessionID(b)) {
		t.Fatal("two decoys share their random or their session ID")
	}
	differ := 0
	for i := range a {
		if a[i] != b[i] {
			differ++
		}
	}
	// random 32, session ID 32, X25519 key 32: about 96 bytes, never the framing
	if differ < 70 || differ > 96 {
		t.Fatalf("%d bytes differ between two decoys, want the 96 random ones", differ)
	}
}

func TestParse(t *testing.T) {
	for _, c := range []struct {
		spec string
		want decoyOption
	}{
		{"auto.chatgpt.com", decoyOption{method: decoyHello, decoy: "chatgpt.com"}},
		{"17.a.b.example.com", decoyOption{method: decoyHello, mode: dropTTL, ttl: 17, decoy: "a.b.example.com"}},
		{"auto-ipopt.chatgpt.com", decoyOption{method: decoyHello, noopFallback: true, decoy: "chatgpt.com"}},
		{"sni.md5.chatgpt.com", decoyOption{method: decoySNI, mode: dropMD5, decoy: "chatgpt.com"}},
		{"record.ipopt.chatgpt.com", decoyOption{method: decoyRecord, mode: dropOptions, decoy: "chatgpt.com"}},
		{"name.255.chatgpt.com", decoyOption{method: decoyName, mode: dropTTL, ttl: 255, decoy: "chatgpt.com"}},
		{"hello.auto.hello.com", decoyOption{method: decoyHello, decoy: "hello.com"}},
		// a name that starts like a method or a drop is still a name, after the drop
		{"auto.sni.md5.example.com", decoyOption{method: decoyHello, decoy: "sni.md5.example.com"}},
	} {
		got, ok := Parse(c.spec)
		if !ok || got.method != c.want.method || got.mode != c.want.mode || got.ttl != c.want.ttl || got.noopFallback != c.want.noopFallback || got.decoy != c.want.decoy {
			t.Errorf("%s: got %+v, %v", c.spec, got, ok)
		}
	}
	for _, bad := range []string{"", "auto", "auto.", "chatgpt.com", "0.a.com", "256.a.com", "fast.a.com", "sni.a.com", "sni", "auto.1.2.3.4", "auto.a.com.", "auto.a b.com", "md5", "HELLO.auto.a.com"} {
		if _, ok := Parse(bad); ok {
			t.Errorf("%q must be refused", bad)
		}
	}
}
