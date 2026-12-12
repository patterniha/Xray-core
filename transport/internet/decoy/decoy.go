package decoy

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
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
	mode         dropMode
	ttl          int
	noopFallback bool
	// controllers set up the hop probe sockets as the dialer set up the real one
	controllers []Controller
}

// Controller is a dialer controller, as net.Dialer.Control takes it.
type Controller = func(network, address string, c syscall.RawConn) error

// Option is a parsed "Spoof222" dialMode option.
type Option = decoyOption

var (
	methodNames = map[string]decoyMethod{"hello": decoyHello, "sni": decoySNI, "record": decoyRecord, "name": decoyName}
	dropNames   = map[string]dropMode{"auto": dropAuto, "auto-ipopt": dropAuto, "ipopt": dropOptions, "md5": dropMD5}
)

// Parse reads what follows "Spoof222." in a dialMode: "[<method>.]<drop>.<name>".
//   - method, how the decoy is built: hello (default, a separate small ClientHello), sni and
//     record (the real ClientHello renamed), name (the SNI bytes only)
//   - drop, how the decoy dies before the server: auto (a TTL measured per server),
//     auto-ipopt (auto, or IPv4 options when no TTL can work), 1..255 (that TTL), ipopt
//     (IPv4 options), md5 (a TCP MD5 signature)
//   - name: the decoy SNI
func Parse(spec string) (*Option, bool) {
	o := &Option{method: decoyHello}
	word, rest, _ := strings.Cut(spec, ".")
	if m, ok := methodNames[word]; ok {
		o.method = m
		word, rest, _ = strings.Cut(rest, ".")
	}
	if mode, ok := dropNames[word]; ok {
		o.mode, o.noopFallback = mode, word == "auto-ipopt"
	} else if ttl, err := strconv.Atoi(word); err == nil && ttl >= 1 && ttl <= 255 {
		o.mode, o.ttl = dropTTL, ttl
	} else {
		return nil, false
	}
	if o.decoy = rest; !ValidName(rest) {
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
		t := &helloTemplate{hello: h, fresh: [][2]int{
			{tlsRecordHeader + tlsHandshakeHeader + 2, tlsSessionIDAt},
			{tlsSessionIDAt + 1, tlsSessionIDAt + 1 + int(h[tlsSessionIDAt])},
		}}
		p, end := helloExtensions(h)
		for q := p + 2; q+tlsExtensionHeader <= min(end, len(h)); q += tlsExtensionHeader + u16(h, q+2) {
			// key_share with one X25519 entry: list length, group, key length, 32 key bytes
			if key := q + tlsExtensionHeader + 6; key+32 <= len(h) && u16(h, q) == 51 && u16(h, q+6) == 0x1d && u16(h, q+8) == 32 {
				t.fresh = append(t.fresh, [2]int{key, key + 32})
			}
		}
		v, _ = helloTemplates.LoadOrStore(name, t)
	}
	t := v.(*helloTemplate)
	h := append([]byte{}, t.hello...)
	for _, span := range t.fresh {
		_, _ = rand.Read(h[span[0]:span[1]])
	}
	return h, nil
}

func buildDecoyPlan(data []byte, o *decoyOption) (plan decoyPlan, ok bool, err error) {
	start, end, found := sniSpan(data)
	if !found {
		return decoyPlan{}, false, nil
	}
	nameOnly := func(how string) decoyPlan {
		return decoyPlan{pre: data[:start], real: data[start:end], decoy: hostDecoy(end-start, o.decoy), tail: data[end:], how: how}
	}
	switch o.method {
	case decoyName:
		return nameOnly("name"), true, nil
	case decoySNI, decoyRecord:
		decoy, ferr := fakeSNIDecoy(data, start, end, o.decoy)
		if ferr != nil {
			return nameOnly("name (sni: " + ferr.Error() + ")"), true, nil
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
					return decoyPlan{real: framed[:n], decoy: one, tail: framed[n:], how: "record"}, true, nil
				}
			}
			return decoyPlan{real: data[:end], decoy: decoy, tail: data[end:], how: "sni (record: no one record decoy)"}, true, nil
		}
		return decoyPlan{real: data[:end], decoy: decoy, tail: data[end:], how: "sni"}, true, nil
	case decoyHello:
		decoy, herr := freshHello(o.decoy)
		if herr != nil {
			return decoyPlan{}, false, errors.New("decoy hello: failed to build the decoy ClientHello").Base(herr)
		}
		framed := tlsRecordSplit(data, len(decoy))
		if framed == nil {
			return nameOnly("name (hello: the ClientHello is not whole in the first write, or not longer than the decoy)"), true, nil
		}
		n := len(decoy)
		return decoyPlan{real: framed[:n], decoy: decoy, tail: framed[n:], how: "hello"}, true, nil
	}
	return decoyPlan{}, false, errors.New("unknown decoy method")
}
