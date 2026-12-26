package decoy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"expvar"
	"io"
	gonet "net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"
)

type decoyMethod int

const (
	decoyHello decoyMethod = iota
	decoySwap
	decoyHex
	decoyGet
	decoyPost
	decoyEmbed
)

var methods = [...]struct {
	word, old string
	plan      func(data []byte, start, end int, o *decoyOption) decoyPlan
}{
	decoyHello: {"hello", "clienthello", helloPlan},
	decoySwap:  {"swap", "fullhello", swapPlan},
	decoyHex:   {"hex", "", hexPlan},
	decoyGet:   {"get", "", requestPlan},
	decoyPost:  {"post", "", requestPlan},
	decoyEmbed: {"embed", "", nil},
}

func methodByWord(word string) (decoyMethod, bool) {
	for m, def := range methods {
		if word != "" && (word == def.word || word == def.old) {
			return decoyMethod(m), true
		}
	}
	return 0, false
}

type dropMode int

const (
	dropAuto dropMode = iota
	dropTTL
	// auto tries these in this order: many networks drop packets with IP options at once
	dropMD5
	dropOptions
	dropKinds
)

var dropWords = [dropKinds]string{dropAuto: "auto", dropOptions: "ipopt", dropMD5: "md5"}

type decoyDrop struct {
	kind dropMode
	ttl  int
}

func (d decoyDrop) String() string {
	if d.kind == dropTTL {
		return "ttl " + strconv.Itoa(d.ttl)
	}
	return dropWords[d.kind]
}

func parseDrop(word string) (decoyDrop, bool) {
	for kind, w := range dropWords {
		if w != "" && w == word {
			return decoyDrop{kind: dropMode(kind)}, true
		}
	}
	ttl, err := strconv.Atoi(word)
	if err != nil {
		return decoyDrop{}, false
	}
	return decoyDrop{kind: dropTTL, ttl: ttl}, true
}

type decoyOption struct {
	method decoyMethod
	drop   decoyDrop
	strict bool
	decoy  string
	raw    []byte
	fresh  [][2]int
	hello  func(name string, below int) []byte
	// Windows: TransmitFile even as administrator, no WinDivert
	transmitFile bool
	// how the real ClientHello is cut into TLS records, a word of cutWords or "" for cut4
	cut string
	// the shortest decoy wanted, 0 for any
	least int
}

var cutWords = map[string]string{
	"cut3": "first cut, name cut only when the name comes after it",
	"cut4": "first cut, name cut always",
}

type Option = decoyOption

type Controller = func(network, address string, c syscall.RawConn) error

var counts = expvar.NewMap("decoy222")

func Count(what string) { counts.Add(what, 1) }

func Parse(spec string) (*Option, bool) {
	o := &Option{}
	word, rest, _ := strings.Cut(spec, ".")
	if word == "strict" {
		o.strict = true
		word, rest, _ = strings.Cut(rest, ".")
	}
	if word == "transmitfile" && strings.Contains(rest, ".") {
		o.transmitFile = true
		word, rest, _ = strings.Cut(rest, ".")
	}
	if cutWords[word] != "" && strings.Contains(rest, ".") {
		o.cut = word
		word, rest, _ = strings.Cut(rest, ".")
	}
	if (word == "cut1" || word == "cut2" || word == "hellostart" || word == "hostname") && strings.Contains(rest, ".") {
		return nil, false
	}
	if m, ok := methodByWord(word); ok && (m == decoyHex || strings.Contains(rest, ".")) {
		o.method = m
		word, rest, _ = strings.Cut(rest, ".")
	}
	if o.cut != "" && o.method != decoyHello && o.method != decoyHex {
		return nil, false
	}
	name, explicitDrop := word, false
	if rest != "" {
		name = word + "." + rest
		if word == "auto-ipopt" {
			return nil, false
		}
		if d, ok := parseDrop(word); ok {
			if d.kind == dropTTL && (d.ttl < 1 || d.ttl > 255 || strconv.Itoa(d.ttl) != word) {
				return nil, false
			}
			o.drop, name, explicitDrop = d, rest, true
		}
	}
	if o.method == decoyEmbed && o.drop.kind != dropAuto && o.drop.kind != dropTTL {
		return nil, false
	}
	if o.method == decoyHex {
		raw, err := hex.DecodeString(strings.TrimPrefix(name, "0x"))
		o.raw, o.fresh = raw, freshSpans(raw)
		return o, err == nil && len(raw) > tlsRecordHeader
	}
	if !validName(name) || !explicitDrop && !strings.Contains(name, ".") {
		return nil, false
	}
	o.decoy = strings.ToLower(name)
	return o, true
}

func NewConn(ctx context.Context, conn gonet.Conn, opt *Option, controllers []Controller) (gonet.Conn, error) {
	if opt.method == decoyEmbed {
		return nil, errors.New("Decoy222: embed is not a kernel decoy")
	}
	o := *opt
	return newDecoyConn(ctx, conn, &o, controllers)
}

func (o *Option) Embedded() bool { return o.method == decoyEmbed }

func (o *Option) Strict() bool { return o.strict }

func (o *Option) TransmitFile() bool { return o.transmitFile }

// Cuts is empty when the dialMode doesn't choose them.
func (o *Option) Cuts() string { return cutWords[o.cut] }

func (o *Option) Method() string { return methods[o.method].word }

func (o *Option) Drop() string { return o.drop.String() }

func (o *Option) EmbedTTL() int {
	if o.drop.kind == dropTTL {
		return o.drop.ttl
	}
	return 1
}

func (o *Option) EmbedName() string { return o.decoy }

func AutoTTL(hop int) int { return (&ttlEntry{hop: hop, margin: ttlMargin}).ttl() }

func SplitName(hello []byte) []byte {
	start, end, ok := sniSpan(hello)
	if !ok {
		return nil
	}
	return tlsRecordSplit(hello, (start+end)/2)
}

func validName(name string) bool {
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
	real, decoy, tail []byte
	how, why          string
}

func buildDecoyPlan(data []byte, o *decoyOption) (decoyPlan, bool) {
	start, end, ok := sniSpan(data)
	if !ok {
		return decoyPlan{why: "the write is no whole ClientHello with a server name (a mask above split or prefixed it?)"}, false
	}
	p := methods[o.method].plan(data, start, end, o)
	return p, len(p.real) > 0
}

func fellBack(p decoyPlan, why string) decoyPlan {
	if p.why != "" {
		why += "; " + p.why
	}
	p.why = why
	return p
}

func swapPlan(data []byte, start, end int, o *decoyOption) decoyPlan {
	head, err := fakeSNIDecoy(data, start, end, o.decoy)
	if err != nil {
		return decoyPlan{why: "swap: " + err.Error()}
	}
	recEnd := tlsRecordEnd(data)
	if len(data) < recEnd || recEnd < tlsHelloEnd(data) {
		return decoyPlan{why: "swap: the ClientHello is not one whole record"}
	}
	cut, last := end+bytesAfterName, recEnd-tlsRecordHeader
	if cut >= last {
		cut = (start + end) / 2
	}
	// the last few bytes go out as a record of their own after the decoy: some filters
	// keep the first copy of a hello until bytes past it arrive, and put it back into a resend
	framed := tlsRecordSplit(data, cut, last)
	if framed == nil {
		return decoyPlan{why: "swap: the ClientHello is too short to frame"}
	}
	whole := append(head, data[end:recEnd]...)
	return decoyPlan{real: framed[:recEnd], decoy: whole, tail: framed[recEnd:], how: "swap"}
}

// frame cuts the real ClientHello into TLS records for a decoy of n bytes. The first cut is
// where the decoy ends: some filters drop the connection unless a record header follows the
// decoy's record. The name cut is in the middle of the real name: other filters read the later
// packets too. They skip a ClientHello that goes on past the end of its record, as in the first
// part, but when the rest needs a second packet, they read that one as a list of extensions.
func (o *decoyOption) frame(data []byte, start, end, n int) []byte {
	if n >= tlsRecordEnd(data) {
		return nil
	}
	name, last := (start+end)/2, n-tlsRecordHeader
	switch {
	case start >= n:
		return tlsRecordSplit(data, n, name)
	case o.cut == "cut3", end > n:
		return tlsRecordSplit(data, n)
	case name >= last:
		// the name ends with the decoy, no room for both: a cut before its extension moves the
		// first cut into the name
		name = start - sniNameAt
	}
	// the header of the name cut moves the rest on
	return tlsRecordSplit(data, name, last)
}

// helloPlan's decoy is Chrome 120's ClientHello: without a post-quantum key share it fits in
// one packet. A real ClientHello that is not longer gets a decoy of its own fingerprint, or
// the small one where that is not shorter either.
func helloPlan(data []byte, start, end int, o *decoyOption) decoyPlan {
	var decoy []byte
	below := tlsRecordEnd(data)
	// Chrome pads a shorter ClientHello to 517 bytes
	if below > 517 {
		decoy = ClientHello(o.decoy, utls.HelloChrome_120, o.least, below)
	}
	if decoy == nil && o.hello != nil {
		decoy = o.hello(o.decoy, below)
	}
	if decoy == nil || len(decoy) >= below {
		var err error
		if decoy, err = freshHello(o.decoy); err != nil {
			return decoyPlan{why: "hello: no decoy ClientHello, " + err.Error()}
		}
	}
	framed := o.frame(data, start, end, len(decoy))
	if framed == nil {
		return fellBack(swapPlan(data, start, end, o), "hello: the ClientHello is not whole in the write, or not longer than the decoy")
	}
	return decoyPlan{real: framed[:len(decoy)], decoy: decoy, tail: framed[len(decoy):], how: "hello"}
}

func hexPlan(data []byte, start, end int, o *decoyOption) decoyPlan {
	framed := o.frame(data, start, end, len(o.raw))
	if framed == nil {
		return decoyPlan{why: "the hex decoy is not shorter than the ClientHello"}
	}
	n := len(o.raw)
	return decoyPlan{real: framed[:n], decoy: refreshed(o.raw, o.fresh), tail: framed[n:], how: "hex"}
}

const requestDecoyBytes = 1200

func requestPlan(data []byte, _, _ int, o *decoyOption) decoyPlan {
	verb, path, how := "GET", "/", "get"
	if o.method == decoyPost {
		verb, path, how = "POST", "/api", "post"
	}
	n := min(len(data)-1, requestDecoyBytes)
	return decoyPlan{real: data[:n], decoy: requestDecoy(verb, path, o.decoy, n), tail: data[n:], how: how}
}

func requestDecoy(verb, path, name string, n int) []byte {
	head := []byte(verb + " " + path + " HTTP/1.1\r\nHost: " + name + "\r\nX-Pad: ")
	d := append(head, bytes.Repeat([]byte("a"), max(0, n-len(head)-4))...)
	return append(d, "\r\n\r\n"...)[:n]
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

func tlsHelloEnd(b []byte) int {
	return tlsRecordHeader + tlsHandshakeHeader + (int(b[6])<<16 | int(b[7])<<8 | int(b[8]))
}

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
	for p += 2; p+tlsExtensionHeader <= min(extEnd, limit); p += tlsExtensionHeader + u16(b, p+2) {
		if u16(b, p) != 0 {
			continue
		}
		start = p + sniNameAt
		n := u16(b, p+sniNameLengthAt)
		if n > 0 && start+n <= limit {
			return start, start + n, true
		}
		return 0, 0, false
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

// fakeSNIDecoy keeps the length: a shorter name is padded with a spare extension, a longer
// one takes its bytes from the session ID.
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
		return nil, errors.New("the session ID is too short for the longer name")
	}
	d := append([]byte{}, hello[:start]...)
	addU16(d, extLenAt, cut)
	for _, at := range []int{sniLengthAt, sniListLengthAt, sniNameLengthAt} {
		addU16(d, extAt+at, -shrink)
	}
	d = append(append(d, white...), filler...)
	d[tlsSessionIDAt] = byte(sidLen - cut)
	from := tlsSessionIDAt + 1 + sidLen - cut
	return append(d[:from], d[from+cut:]...), nil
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

// ClientHello is a ClientHello of fingerprint id for name, shorter than below, preferably
// one of at least least bytes with name early enough to be in the first packet.
func ClientHello(name string, id utls.ClientHelloID, least, below int) (fits []byte) {
	for range 24 {
		u := utls.UClient(nil, &utls.Config{ServerName: name, InsecureSkipVerify: true}, id)
		if u.BuildHandshakeState() != nil {
			break
		}
		raw := u.HandshakeState.Hello.Raw
		hello := append([]byte{0x16, 3, 1, byte(len(raw) >> 8), byte(len(raw))}, raw...)
		if len(hello) < below {
			fits = hello
			if len(hello) >= least && bytes.Index(hello, []byte(name)) < 1000 {
				break
			}
		}
		id.Seed = nil // a new shape for the randomized fingerprints
	}
	return fits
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

type helloTemplate struct {
	hello []byte
	fresh [][2]int
}

var helloTemplates sync.Map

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

// partialHello: b is the start of a ClientHello record, a later write brings the rest.
func partialHello(b []byte) bool {
	return len(b) > 0 && b[0] == tlsHandshakeRecord && (len(b) == 1 || b[1] == 3) &&
		(len(b) <= tlsRecordHeader || b[tlsRecordHeader] == tlsClientHello && len(b) < tlsRecordEnd(b))
}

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
