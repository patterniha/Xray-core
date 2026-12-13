package decoy

import (
	"bytes"
	"encoding/hex"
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
			case "fullhello", "clienthello":
				wellFormed(t, plan.decoy)
				if sid := helloSessionID(plan.decoy); plan.how == "clienthello" && (sid == nil || bytes.Equal(sid, helloSessionID(appData))) {
					t.Fatal("hello: Read tells the decoy from the real ClientHello by its own session ID")
				}
				if nameOf(t, plan.decoy) != decoy {
					t.Fatalf("%s: decoy names %q", plan.how, nameOf(t, plan.decoy))
				}
			case "hellostart":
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

func TestHexPlan(t *testing.T) {
	hello, err := freshHello("real.example.org")
	if err != nil {
		t.Fatal(err)
	}
	o, _ := Parse("hex.auto." + hex.EncodeToString([]byte("GET / HTTP/1.1\r\nHost: a.com\r\n\r\n")))
	plan, ok, err := buildDecoyPlan(hello, o)
	if !ok || err != nil || len(plan.real) != len(o.raw) || !bytes.Equal(plan.decoy, o.raw) || u16(plan.real, 3) != len(o.raw)-tlsRecordHeader {
		t.Fatalf("plan %+v, %v, %v", plan, ok, err)
	}
	if len(plan.real)+len(plan.tail) != len(hello)+tlsRecordHeader {
		t.Fatal("the real bytes are not the hello in two records")
	}
	small, _ := freshHello("a.com")
	o, _ = Parse("hex.auto." + hex.EncodeToString(small))
	a, _, _ := buildDecoyPlan(hello, o)
	b, _, _ := buildDecoyPlan(hello, o)
	as, ae, _ := sniSpan(a.decoy)
	if len(o.fresh) != 3 || bytes.Equal(a.decoy, b.decoy) || bytes.Equal(helloSessionID(a.decoy), helloSessionID(b.decoy)) || string(a.decoy[as:ae]) != "a.com" || len(a.decoy) != len(small) {
		t.Fatalf("a ClientHello decoy must change per connection and keep its name: %d spans", len(o.fresh))
	}
	for cut := range small {
		freshSpans(small[:cut])
	}
	o.raw, o.fresh = make([]byte, len(hello)), nil
	if _, ok, _ := buildDecoyPlan(hello, o); ok {
		t.Fatal("a decoy as long as the hello must not be planned")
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
		{"hellostart.md5.chatgpt.com", decoyOption{method: decoySNI, mode: dropMD5, decoy: "chatgpt.com"}},
		{"fullhello.ipopt.chatgpt.com", decoyOption{method: decoyRecord, mode: dropOptions, decoy: "chatgpt.com"}},
		{"hostname.255.chatgpt.com", decoyOption{method: decoyName, mode: dropTTL, ttl: 255, decoy: "chatgpt.com"}},
		{"clienthello.auto.hello.com", decoyOption{method: decoyHello, decoy: "hello.com"}},
		{"strict.fullhello.17.chatgpt.com", decoyOption{method: decoyRecord, mode: dropTTL, ttl: 17, strict: true, decoy: "chatgpt.com"}},
		{"strict.auto.chatgpt.com", decoyOption{method: decoyHello, strict: true, decoy: "chatgpt.com"}},
		{"auto.ChatGPT.COM", decoyOption{method: decoyHello, decoy: "chatgpt.com"}},
		{"embed.auto.chatgpt.com", decoyOption{method: decoyEmbed, decoy: "chatgpt.com"}},
		{"strict.embed.3.chatgpt.com", decoyOption{method: decoyEmbed, mode: dropTTL, ttl: 3, strict: true, decoy: "chatgpt.com"}},
		// a name that starts like a method or a drop is still a name, after the drop
		{"auto.hostname.md5.example.com", decoyOption{method: decoyHello, decoy: "hostname.md5.example.com"}},
	} {
		got, ok := Parse(c.spec)
		if !ok || got.method != c.want.method || got.mode != c.want.mode || got.ttl != c.want.ttl || got.noopFallback != c.want.noopFallback || got.strict != c.want.strict || got.decoy != c.want.decoy {
			t.Errorf("%s: got %+v, %v", c.spec, got, ok)
		}
	}
	if o, ok := Parse("hex.17.474554202F20"); !ok || o.method != decoyHex || string(o.raw) != "GET / " {
		t.Errorf("hex: got %+v, %v", o, ok)
	}
	if o, _ := Parse("embed.auto.a.com"); o.EmbedTTL() != 1 || !o.Embedded() {
		t.Errorf("embed auto: ttl %d", o.EmbedTTL())
	}
	for _, bad := range []string{"hex.auto.4745542", "hex.auto.4745542F20", "hex.auto.chatgpt.com", "hex.auto.", "embed.md5.a.com", "embed.ipopt.a.com", "embed.auto-ipopt.a.com", "embed.a.com", "", "auto", "auto.", "chatgpt.com", "0.a.com", "256.a.com", "fast.a.com", "hellostart.a.com", "hellostart", "hello.auto.a.com", "sni.auto.a.com", "strict", "strict.auto", "auto.1.2.3.4", "auto.a.com.", "auto.a b.com", "md5", "HELLO.auto.a.com", "+5.a.com", "017.a.com"} {
		if _, ok := Parse(bad); ok {
			t.Errorf("%q must be refused", bad)
		}
	}
}

// With nothing after the ClientHello, record keeps its last byte out of the decoy: sent
// after it, that byte lets the kernel resend the lost decoy at once.
func TestRecordPlanLeavesATail(t *testing.T) {
	h := hello(t, "blocked-site.example.org")
	plan, ok, err := buildDecoyPlan(h, &decoyOption{method: decoyRecord, decoy: "ok.example.com"})
	if err != nil || !ok || plan.how != "fullhello" {
		t.Fatalf("plan %q ok %v err %v", plan.how, ok, err)
	}
	if len(plan.tail) != 1 || len(plan.real) != len(plan.decoy) {
		t.Fatalf("tail %d bytes, real %d, decoy %d", len(plan.tail), len(plan.real), len(plan.decoy))
	}
	seen := append(append([]byte{}, plan.decoy...), plan.tail...)
	wellFormed(t, seen)
	if nameOf(t, seen) != "ok.example.com" {
		t.Fatalf("the middlebox reads %q", nameOf(t, seen))
	}
	if !bytes.Equal(reassemble(t, append(append([]byte{}, plan.real...), plan.tail...)), reassemble(t, h)) {
		t.Fatal("the real stream changed")
	}
}

func TestSecondHelloAt(t *testing.T) {
	h := hello(t, "blocked-site.example.org")
	ccs := []byte{0x14, 3, 3, 0, 1, 1}
	for _, c := range []struct {
		p    []byte
		want int
	}{
		{h, 0},
		{append(append([]byte{}, ccs...), h...), 6},
		{ccs, -1},
		{append(append([]byte{}, ccs...), 0x17, 3, 3, 0, 2, 1, 2), -1},
		{[]byte{0x16, 3, 3, 0, 4, 0x10, 0, 0, 0}, -1},
		{nil, -1},
	} {
		if got := secondHelloAt(c.p); got != c.want {
			t.Errorf("% x...: got %d, want %d", c.p[:min(len(c.p), 8)], got, c.want)
		}
	}
	if !isChangeCipherSpec(ccs) || isChangeCipherSpec(h) {
		t.Error("isChangeCipherSpec")
	}
}
