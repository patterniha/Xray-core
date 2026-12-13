package decoy

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"io"
	gonet "net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

type decoyMethod int

const (
	decoySNI decoyMethod = iota
	decoyName
	decoyRecord
	decoyHello
	decoyHex
	decoyEmbed
)

type dropMode int

const (
	dropAuto dropMode = iota
	dropTTL
	dropOptions
	dropMD5
)

type decoyOption struct {
	method       decoyMethod
	decoy        string
	raw          []byte
	fresh        [][2]int
	mode         dropMode
	ttl          int
	noopFallback bool
	strict       bool
	// controllers set up the hop probe sockets as the dialer set up the real one
	controllers []Controller
}

// Controller is a dialer controller, as net.Dialer.Control takes it.
type Controller = func(network, address string, c syscall.RawConn) error

// Option is a parsed "Decoy222" dialMode option.
type Option = decoyOption

var (
	methodNames = map[string]decoyMethod{"clienthello": decoyHello, "hellostart": decoySNI, "fullhello": decoyRecord, "hostname": decoyName, "hex": decoyHex, "embed": decoyEmbed}
	dropNames   = map[string]dropMode{"auto": dropAuto, "auto-ipopt": dropAuto, "ipopt": dropOptions, "md5": dropMD5}
)

// Parse reads what follows "Decoy222." in a dialMode: "[strict.][<method>.]<drop>.<name>".
//   - strict: a connection that can't send the decoy as configured is closed, not sent unchanged
//   - method, what the decoy replaces: clienthello (default, a separate small ClientHello),
//     fullhello (the whole ClientHello, renamed), hellostart (the ClientHello up to the end
//     of its server name, renamed), hostname (the server name bytes only), hex (like
//     clienthello, the decoy being the given bytes), embed (the decoy rides in an extension of
//     the real ClientHello and the bytes before it leave with a low TTL, so it is the first
//     data a middlebox sees; any OS, needs TLS or REALITY with a uTLS fingerprint)
//   - drop, how the decoy dies before the server: auto (a TTL measured per server),
//     auto-ipopt (auto, or IPv4 options when no TTL can work), 1..255 (that TTL), ipopt
//     (IPv4 options, no IPv6), md5 (a TCP MD5 signature); with embed, the TTL of the
//     bytes before the decoy: auto (1) or 1..255
//   - name: the decoy SNI; with the method hex, the decoy's own bytes in hex (6 or more); when they
//     are a ClientHello, its random, session ID and key shares are new on each connection
func Parse(spec string) (*Option, bool) {
	o := &Option{method: decoyHello}
	word, rest, _ := strings.Cut(spec, ".")
	if word == "strict" {
		o.strict = true
		word, rest, _ = strings.Cut(rest, ".")
	}
	if m, ok := methodNames[word]; ok {
		o.method = m
		word, rest, _ = strings.Cut(rest, ".")
	}
	if mode, ok := dropNames[word]; ok {
		o.mode, o.noopFallback = mode, word == "auto-ipopt"
	} else if ttl, err := strconv.Atoi(word); err == nil && ttl >= 1 && ttl <= 255 && strconv.Itoa(ttl) == word {
		o.mode, o.ttl = dropTTL, ttl
	} else {
		return nil, false
	}
	if o.method == decoyEmbed && (o.mode == dropOptions || o.mode == dropMD5 || o.noopFallback) {
		return nil, false
	}
	if o.method == decoyHex {
		raw, err := hex.DecodeString(rest)
		o.raw, o.fresh = raw, freshSpans(raw)
		return o, err == nil && len(raw) > tlsRecordHeader
	}
	// lower case: a filter may compare the name byte by byte
	if o.decoy = strings.ToLower(rest); !ValidName(rest) {
		return nil, false
	}
	return o, true
}

// NewConn wraps a dialed TCP connection: before its first write, a TLS ClientHello, the
// decoy that opt describes goes out and dies before the server; the kernel's retransmission
// carries the real bytes. controllers set up the hop probe sockets as the dialer did conn.
func NewConn(conn gonet.Conn, opt *Option, controllers []Controller) (gonet.Conn, error) {
	o := *opt
	o.controllers = controllers
	return newDecoyConn(conn, &o)
}

func (o *Option) Embedded() bool { return o.method == decoyEmbed }

func (o *Option) Strict() bool { return o.strict }

func (o *Option) EmbedTTL() int {
	if o.mode == dropTTL {
		return o.ttl
	}
	return 1
}

func (o *Option) EmbedHello() ([]byte, error) { return freshHello(o.decoy) }

// SplitName returns a ClientHello record as two TLS records cut in the middle of its
// server name, nil when it has none: a filter that reads each packet finds no whole name.
func SplitName(hello []byte) []byte {
	start, end, ok := sniSpan(hello)
	if !ok {
		return nil
	}
	return tlsRecordSplit(hello, (start+end)/2)
}

// ValidName: crypto/tls sends no SNI for an IP address and trims a trailing dot.
func ValidName(name string) bool {
	if name == "" || len(name) > 253 || gonet.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
	}
	for _, c := range []byte(name) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

type decoyPlan struct {
	pre, real, decoy, tail []byte
	how                    string
}

const (
	tlsHandshakeRecord = 0x16
	tlsClientHello     = 0x01
	tlsRecordHeader    = 5
	tlsHandshakeHeader = 4
	tlsSessionIDAt     = tlsRecordHeader + tlsHandshakeHeader + 2 + 32
	tlsExtensionHeader = 4
	sniNameAt          = 9
	sniLengthAt        = 2
	sniListLengthAt    = 4
	sniNameLengthAt    = 7
	bytesAfterName     = 16
)

func u16(b []byte, at int) int { return int(binary.BigEndian.Uint16(b[at:])) }

func putU16(b []byte, at, v int) { binary.BigEndian.PutUint16(b[at:], uint16(v)) }

func addU16(b []byte, at, delta int) { putU16(b, at, u16(b, at)+delta) }

func tlsRecordEnd(b []byte) int { return tlsRecordHeader + u16(b, 3) }

// helloSessionID returns the legacy session ID of a ClientHello or ServerHello record, nil
// when b is too short to hold it or the ID is empty.
func helloSessionID(b []byte) []byte {
	if len(b) <= tlsSessionIDAt || b[0] != tlsHandshakeRecord {
		return nil
	}
	n := int(b[tlsSessionIDAt])
	if n == 0 || len(b) < tlsSessionIDAt+1+n {
		return nil
	}
	return b[tlsSessionIDAt+1 : tlsSessionIDAt+1+n]
}

func tlsHelloEnd(b []byte) int {
	return tlsRecordHeader + tlsHandshakeHeader + (int(b[6])<<16 | int(b[7])<<8 | int(b[8]))
}

func helloExtensions(b []byte) (int, int) {
	p := tlsSessionIDAt
	p += 1 + int(b[p])
	p += 2 + u16(b, p)
	p += 1 + int(b[p])
	return p, p + 2 + u16(b, p)
}

func sniSpan(b []byte) (start, end int, ok bool) {
	defer func() {
		if recover() != nil {
			start, end, ok = 0, 0, false
		}
	}()
	if len(b) <= tlsRecordHeader || b[0] != tlsHandshakeRecord || b[tlsRecordHeader] != tlsClientHello {
		return 0, 0, false
	}
	limit := min(len(b), tlsRecordEnd(b))
	p, extEnd := helloExtensions(b)
	if p+2 > limit {
		return 0, 0, false
	}
	p += 2
	for p+tlsExtensionHeader <= min(extEnd, limit) {
		kind, size := u16(b, p), u16(b, p+2)
		if kind == 0 {
			start = p + sniNameAt
			n := u16(b, p+sniNameLengthAt)
			if n > 0 && start+n <= limit {
				return start, start + n, true
			}
			return 0, 0, false
		}
		p += tlsExtensionHeader + size
	}
	return 0, 0, false
}

func extensionTypes(b []byte, p, end int) (map[uint16]bool, int) {
	seen := map[uint16]bool{}
	q := p + 2
	for q+tlsExtensionHeader <= min(end, len(b)) {
		seen[uint16(u16(b, q))] = true
		q += tlsExtensionHeader + u16(b, q+2)
	}
	return seen, q
}

func spareType(seen map[uint16]bool) []byte {
	for v := 0x0a; v < 0x100; v += 0x10 {
		if !seen[uint16(v<<8|v)] {
			return []byte{byte(v), byte(v)}
		}
	}
	return nil
}

func fakeSNIDecoy(hello []byte, start, end int, name string) (decoy []byte, err error) {
	defer func() {
		if recover() != nil {
			decoy, err = nil, errors.New("malformed ClientHello")
		}
	}()
	white := []byte(name)
	shrink := (end - start) - len(white)
	sidLen := int(hello[tlsSessionIDAt])
	extLenAt, extEnd := helloExtensions(hello)
	extAt := start - sniNameAt
	var filler []byte
	cut := 0
	if shrink < 0 {
		cut = -shrink
	} else if shrink > 0 {
		cut = max(0, tlsExtensionHeader-shrink)
		seen, _ := extensionTypes(hello, extLenAt, extEnd)
		spare := spareType(seen)
		if spare == nil {
			return nil, errors.New("no spare extension type")
		}
		body := max(0, shrink-tlsExtensionHeader)
		filler = append(append(spare, byte(body>>8), byte(body)), make([]byte, body)...)
	}
	if cut > sidLen {
		return nil, errors.New("the session id is too short for the longer decoy name")
	}
	d := append([]byte{}, hello[:start]...)
	addU16(d, extLenAt, cut)
	for _, at := range []int{sniLengthAt, sniListLengthAt, sniNameLengthAt} {
		addU16(d, extAt+at, -shrink)
	}
	d = append(append(d, white...), filler...)
	d[tlsSessionIDAt] = byte(sidLen - cut)
	from := tlsSessionIDAt + 1 + sidLen - cut
	d = append(d[:from], d[from+cut:]...)
	if len(d) != end {
		return nil, errors.New("internal error: decoy length mismatch")
	}
	return d, nil
}

const letters = "abcdefghijklmnopqrstuvwxyz"

func randomLetters(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = letters[int(b[i])%len(letters)]
	}
	return b
}

func hostDecoy(n int, white string) []byte {
	spare := n - len(white)
	switch {
	case spare == 0:
		return []byte(white)
	case spare >= 2 && spare <= 64:
		return append(append(randomLetters(spare-1), '.'), white...)
	case n >= 6:
		return append(randomLabels(n-4), ".com"...)
	default:
		return randomLetters(n)
	}
}

func randomLabels(n int) []byte {
	b := randomLetters(n)
	for i := 63; i < n; i += 64 {
		b[min(i, n-2)] = '.'
	}
	return b
}

func growHello(hello []byte, at, n int) (grown []byte) {
	defer func() {
		if recover() != nil {
			grown = nil
		}
	}()
	if n < tlsExtensionHeader || hello[0] != tlsHandshakeRecord || len(hello) != tlsRecordEnd(hello) {
		return nil
	}
	p, end := helloExtensions(hello)
	seen, stopped := extensionTypes(hello, p, end)
	if stopped != end || at < p+2 || at > end {
		return nil
	}
	spare := spareType(seen)
	if spare == nil {
		return nil
	}
	g := append([]byte{}, hello[:at]...)
	g = append(g, spare...)
	g = append(g, byte((n-tlsExtensionHeader)>>8), byte(n-tlsExtensionHeader))
	g = append(g, make([]byte, n-tlsExtensionHeader)...)
	g = append(g, hello[at:]...)
	putU16(g, 3, len(g)-tlsRecordHeader)
	hs := len(g) - tlsRecordHeader - tlsHandshakeHeader
	g[6], g[7], g[8] = byte(hs>>16), byte(hs>>8), byte(hs)
	putU16(g, p, u16(hello, p)+n)
	return g
}

func tlsRecordSplit(data []byte, cuts ...int) []byte {
	if len(data) <= tlsRecordHeader || data[0] != tlsHandshakeRecord {
		return nil
	}
	end := tlsRecordEnd(data)
	if end > len(data) {
		return nil
	}
	body := data[tlsRecordHeader:end]
	bounds := []int{0}
	for _, c := range cuts {
		c -= tlsRecordHeader
		if c <= bounds[len(bounds)-1] || c >= len(body) {
			return nil
		}
		bounds = append(bounds, c)
	}
	bounds = append(bounds, len(body))
	var out []byte
	for i := 0; i+1 < len(bounds); i++ {
		part := body[bounds[i]:bounds[i+1]]
		out = append(out, data[0], data[1], data[2], byte(len(part)>>8), byte(len(part)))
		out = append(out, part...)
	}
	return append(out, data[end:]...)
}

func smallHello(name string) ([]byte, error) {
	client, server := gonet.Pipe()
	defer server.Close()
	go func() {
		c := tls.Client(client, &tls.Config{ServerName: name, InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519}, NextProtos: []string{"http/1.1"}})
		_ = c.Handshake()
		client.Close()
	}()
	_ = server.SetDeadline(time.Now().Add(2 * time.Second))
	head := make([]byte, tlsRecordHeader)
	if _, err := io.ReadFull(server, head); err != nil {
		return nil, err
	}
	body := make([]byte, u16(head, 3))
	if _, err := io.ReadFull(server, body); err != nil {
		return nil, err
	}
	return append(head, body...), nil
}

// helloTemplate is a decoy ClientHello for one name, and the spans that change per
// connection: random, session ID, X25519 key share.
type helloTemplate struct {
	hello []byte
	fresh [][2]int
}

var helloTemplates sync.Map

// freshHello returns a decoy ClientHello for name: built once (about 0.1 ms), then copied
// with fresh random bytes in the spans a real client would change.
func freshHello(name string) ([]byte, error) {
	v, ok := helloTemplates.Load(name)
	if !ok {
		h, err := smallHello(name)
		if err != nil {
			return nil, err
		}
		v, _ = helloTemplates.LoadOrStore(name, &helloTemplate{hello: h, fresh: freshSpans(h)})
	}
	t := v.(*helloTemplate)
	return refreshed(t.hello, t.fresh), nil
}

// freshSpans returns the random, session ID and key share keys of a ClientHello record,
// nil when h is not one.
func freshSpans(h []byte) (spans [][2]int) {
	defer func() {
		if recover() != nil {
			spans = nil
		}
	}()
	if len(h) <= tlsSessionIDAt || h[0] != tlsHandshakeRecord || h[tlsRecordHeader] != tlsClientHello {
		return nil
	}
	add := func(from, to int) {
		_ = h[from:to]
		spans = append(spans, [2]int{from, to})
	}
	add(tlsRecordHeader+tlsHandshakeHeader+2, tlsSessionIDAt)
	add(tlsSessionIDAt+1, tlsSessionIDAt+1+int(h[tlsSessionIDAt]))
	p, end := helloExtensions(h)
	for q := p + 2; q+tlsExtensionHeader <= end; q += tlsExtensionHeader + u16(h, q+2) {
		if u16(h, q) != 51 {
			continue
		}
		// key_share: list length, then group, key length, key
		list := q + tlsExtensionHeader + 2
		for k := list; k+4 <= list+u16(h, list-2); k += 4 + u16(h, k+2) {
			add(k+4, k+4+u16(h, k+2))
		}
	}
	return spans
}

func refreshed(hello []byte, spans [][2]int) []byte {
	h := append([]byte{}, hello...)
	for _, span := range spans {
		_, _ = rand.Read(h[span[0]:span[1]])
	}
	return h
}

func isChangeCipherSpec(p []byte) bool {
	return len(p) == 6 && p[0] == 0x14 && p[3] == 0 && p[4] == 1
}

// secondHelloAt returns where a ClientHello record starts in p: 0, 6 after a
// ChangeCipherSpec record, or -1.
func secondHelloAt(p []byte) int {
	at := 0
	if len(p) > 6 && isChangeCipherSpec(p[:6]) {
		at = 6
	}
	if len(p) > at+tlsRecordHeader && p[at] == tlsHandshakeRecord && p[at+tlsRecordHeader] == tlsClientHello {
		return at
	}
	return -1
}

func buildDecoyPlan(data []byte, o *decoyOption) (plan decoyPlan, ok bool, err error) {
	start, end, found := sniSpan(data)
	if !found {
		return decoyPlan{}, false, nil
	}
	nameOnly := func(how string) decoyPlan {
		decoy := hostDecoy(end-start, o.decoy)
		// "(...)" in how is logged as a warning
		if !bytes.HasSuffix(decoy, []byte(o.decoy)) {
			how += " (a random name: " + o.decoy + " does not fit the " + strconv.Itoa(end-start) + " bytes of the real one)"
		}
		return decoyPlan{pre: data[:start], real: data[start:end], decoy: decoy, tail: data[end:], how: how}
	}
	switch o.method {
	case decoyName:
		return nameOnly("hostname"), true, nil
	case decoySNI, decoyRecord:
		decoy, ferr := fakeSNIDecoy(data, start, end, o.decoy)
		if ferr != nil {
			return nameOnly("hostname (hellostart: " + ferr.Error() + ")"), true, nil
		}
		if o.method == decoyRecord {
			recEnd := tlsRecordEnd(data)
			if len(data) >= recEnd && recEnd >= tlsHelloEnd(data) {
				cut := end + bytesAfterName
				if cut >= recEnd {
					cut = (start + end) / 2
				}
				framed := tlsRecordSplit(data, cut)
				whole := append(append([]byte{}, decoy...), data[end:recEnd]...)
				if one := growHello(whole, end, tlsRecordHeader); framed != nil && one != nil {
					n := len(one)
					// the last byte, the same in both, goes out after the decoy: with data in flight
					// behind the lost decoy the kernel resends at once, not after its 200 ms timer
					if len(framed) == n && one[n-1] == framed[n-1] {
						n--
					}
					return decoyPlan{real: framed[:n], decoy: one[:n], tail: framed[n:], how: "fullhello"}, true, nil
				}
			}
			return decoyPlan{real: data[:end], decoy: decoy, tail: data[end:], how: "hellostart (fullhello: no one record decoy)"}, true, nil
		}
		return decoyPlan{real: data[:end], decoy: decoy, tail: data[end:], how: "hellostart"}, true, nil
	case decoyHex:
		framed := tlsRecordSplit(data, len(o.raw))
		if framed == nil {
			return decoyPlan{how: "the hex decoy is not shorter than the ClientHello"}, false, nil
		}
		n := len(o.raw)
		return decoyPlan{real: framed[:n], decoy: refreshed(o.raw, o.fresh), tail: framed[n:], how: "hex"}, true, nil
	case decoyHello:
		decoy, herr := freshHello(o.decoy)
		if herr != nil {
			// for example a Go runtime that may not use X25519
			return nameOnly("hostname (clienthello: no decoy ClientHello, " + herr.Error() + ")"), true, nil
		}
		framed := tlsRecordSplit(data, len(decoy))
		if framed == nil {
			full := *o
			full.method = decoyRecord
			plan, ok, err = buildDecoyPlan(data, &full)
			plan.how += " (clienthello: the ClientHello is not whole in the write, or not longer than the decoy)"
			return plan, ok, err
		}
		n := len(decoy)
		return decoyPlan{real: framed[:n], decoy: decoy, tail: framed[n:], how: "clienthello"}, true, nil
	}
	return decoyPlan{}, false, errors.New("unknown decoy method")
}
