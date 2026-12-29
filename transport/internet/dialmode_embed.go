//go:build unix || windows

package internet

import (
	"bytes"
	"context"
	goerrors "errors"
	gonet "net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/decoy"
)

const (
	// the highest TTL that embed tries, how long a search may take, and the pause after one that
	// found nothing
	embedMost   = 8
	embedSearch = 10 * time.Second
	embedPause  = 30 * time.Second
)

// embedTTL is the TTL that embed uses for one server from one local IP. The part in front of the
// decoy has to die before the firewall, but some lines let nothing through after bytes that they
// did not see. It is 1, or what the last search found from there, until a connection gets no
// answer: then the next one searches.
type embedTTL struct {
	key       [2]string // the local and the server IP
	ttl       atomic.Int32
	silent    atomic.Bool
	searching sync.Mutex
	next      time.Time // no search before
}

var (
	embedTTLs  sync.Map // by key, only of servers that once gave no answer
	embedFound sync.Map // the TTL of the last search, by local IP
)

func embedTTLFor(conn net.Conn) *embedTTL {
	from, _, _ := gonet.SplitHostPort(conn.LocalAddr().String())
	server, _, _ := gonet.SplitHostPort(conn.RemoteAddr().String())
	e := &embedTTL{key: [2]string{from, server}}
	if known, ok := embedTTLs.Load(e.key); ok {
		return known.(*embedTTL)
	}
	e.ttl.Store(1)
	if found, ok := embedFound.Load(from); ok {
		e.ttl.Store(found.(int32))
	}
	return e
}

func (e *embedTTL) get(search func(inUse int32) int32) int {
	if e.silent.Load() {
		e.searching.Lock()
		defer e.searching.Unlock()
		if e.silent.Load() && time.Now().After(e.next) {
			if ttl := search(e.ttl.Load()); ttl > 0 {
				e.ttl.Store(ttl)
				embedFound.Store(e.key[0], ttl)
			} else {
				e.next = time.Now().Add(embedPause)
			}
			e.silent.Store(false)
		}
	}
	return int(e.ttl.Load())
}

func (e *embedTTL) told(ttl int, answered bool) {
	if !answered {
		known, _ := embedTTLs.LoadOrStore(e.key, e)
		e = known.(*embedTTL)
	}
	if ttl == int(e.ttl.Load()) {
		e.silent.Store(!answered)
	}
}

// embedConn sends the first ClientHello in two parts: up to the decoy that tls.EmbedDecoy
// put inside it with a low TTL, so it dies on the way and the decoy leads until the kernel
// retransmits that part.
type embedConn struct {
	net.Conn
	ctx           context.Context
	name          string
	decoy         []byte
	ttl           int
	auto          *embedTTL // nil when the dialMode has a TTL
	redial        func(ctx context.Context) (net.Conn, error)
	waiting       time.Time // since when the server has to answer
	ipv6          bool
	strict        bool
	helloSent     bool
	handshakeDone bool
}

// redial makes another connection to the same server.
func newEmbedConn(ctx context.Context, conn net.Conn, opt *decoy.Option, redial func(ctx context.Context) (net.Conn, error)) (net.Conn, error) {
	c := &embedConn{Conn: conn, ctx: ctx, name: opt.EmbedName(), ttl: opt.EmbedTTL(), redial: redial, ipv6: addrIsIPv6(conn.RemoteAddr()), strict: opt.Strict()}
	if opt.Drop() == "auto" {
		c.auto = embedTTLFor(conn)
	}
	return c, nil
}

func (c *embedConn) DecoyName() string { return c.name }

func (c *embedConn) SetDecoy(hello []byte) { c.decoy = hello }

func (c *embedConn) TcpMaskConn() {}

func (c *embedConn) RawConn() net.Conn { return c.Conn }

func (c *embedConn) Splice() bool { return true }

func (c *embedConn) SyscallConn() (syscall.RawConn, error) {
	if sc, ok := c.Conn.(syscall.Conn); ok {
		return sc.SyscallConn()
	}
	return nil, errors.New("no socket")
}

func (c *embedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if !c.waiting.IsZero() && (n > 0 || err != nil) {
		// a connection that this side closed at once tells nothing
		if time.Since(c.waiting) >= time.Second || !goerrors.Is(err, gonet.ErrClosed) {
			c.auto.told(c.ttl, fromServer(p[:n]))
		}
		c.waiting = time.Time{}
	}
	return n, err
}

// fromServer tells whether b starts with a TLS handshake or alert record, a block page does not.
func fromServer(b []byte) bool { return len(b) > 0 && (b[0] == 0x16 || b[0] == 0x15) }

// search sends the ClientHello p on new connections with one TTL after another, the one in use
// first, and returns the first that gets an answer, or 0.
func (c *embedConn) search(p []byte, inUse int32) int32 {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.ctx), embedSearch)
	defer cancel()
	answered := make(chan int32, embedMost)
	for ttl := range int32(embedMost + 1) {
		if ttl == 0 {
			ttl = inUse
		} else if ttl == inUse {
			continue
		}
		start := time.Now()
		conn, err := c.redial(ctx)
		if err != nil {
			break
		}
		go func() {
			if c.try(ctx, conn, p, int(ttl)) {
				answered <- ttl
			}
		}()
		select {
		case found := <-answered:
			errors.LogInfo(c.ctx, "Decoy222 embed: ", c.RemoteAddr(), " answers with ttl ", found)
			return found
		case <-time.After(min(time.Second, max(300*time.Millisecond, 4*time.Since(start)))):
		}
	}
	errors.LogInfo(c.ctx, "Decoy222 embed: ", c.RemoteAddr(), " does not answer with any ttl up to ", embedMost)
	return 0
}

// try tells whether the server answers the ClientHello p on conn.
func (c *embedConn) try(ctx context.Context, conn net.Conn, p []byte, ttl int) bool {
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0) // reset, nothing is sent again
	}
	if _, err := (&embedConn{Conn: conn, ctx: ctx, decoy: c.decoy, ttl: ttl, ipv6: c.ipv6, strict: true}).Write(p); err != nil {
		return false
	}
	answer := make([]byte, 1)
	n, _ := conn.Read(answer)
	return fromServer(answer[:n])
}

func (c *embedConn) Write(p []byte) (int, error) {
	if c.handshakeDone {
		return c.Conn.Write(p)
	}
	n := len(p)
	if split := decoy.SplitName(p); split != nil {
		p = split
	} else {
		c.handshakeDone = n > 0 && p[0] == 0x17
	}
	if c.helloSent {
		return c.write(p, n)
	}
	c.helloSent = true
	at := bytes.Index(p, c.decoy)
	if at <= 0 {
		return c.withoutDecoy(p, n, "no decoy in the first write")
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return c.withoutDecoy(p, n, err.Error())
	}
	if c.auto != nil {
		c.ttl = c.auto.get(func(inUse int32) int32 { return c.search(p, inUse) })
	}
	defaultTTL, err := getSocketTTL(raw, c.ipv6)
	if err == nil {
		err = setSocketTTL(raw, c.ipv6, c.ttl)
	}
	if err != nil {
		return c.withoutDecoy(p, n, "can't set the TTL: "+err.Error())
	}
	if c.auto != nil {
		c.waiting = time.Now()
	}
	if c.redial != nil { // else this is a try
		decoy.CloseSilent(c.ctx, c.Conn, raw)
	}
	_, err = c.Conn.Write(p[:at])
	if err == nil && !waitSent(raw, uint64(at)) {
		errors.LogWarning(c.ctx, "Decoy222 embed: low TTL part not sent within 1ms")
	}
	if rerr := setSocketTTL(raw, c.ipv6, defaultTTL); rerr != nil && err == nil {
		err = errors.New("Decoy222 embed: can't restore the TTL").Base(rerr)
	}
	if err != nil {
		return 0, err
	}
	if _, err := c.Conn.Write(p[at:]); err != nil {
		return 0, err
	}
	decoy.Count("sent")
	errors.LogInfo(c.ctx, "Decoy222 embed: sent with ttl ", c.ttl)
	return n, nil
}

func (c *embedConn) withoutDecoy(p []byte, n int, why string) (int, error) {
	c.handshakeDone = true
	if c.strict {
		return 0, errors.New("Decoy222 embed: ", why)
	}
	decoy.Count("unchanged")
	errors.LogWarning(c.ctx, "Decoy222 embed: ", why, ", sent without a decoy to ", c.RemoteAddr())
	return c.write(p, n)
}

func (c *embedConn) write(p []byte, n int) (int, error) {
	if _, err := c.Conn.Write(p); err != nil {
		return 0, err
	}
	return n, nil
}
