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
