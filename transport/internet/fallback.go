package internet

import (
	"context"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

const defaultFallbackBuffer = 16384 // 16 KiB

// applyResponseFallback wraps a successfully dialed TCP conn with the no-response
// fallback: if the target sends no byte before the connection ends (FIN/RST/
// error) or waitMs elapses, the buffered request is replayed to dest through the
// outbound tagged Fallback.NoResponseFallbackDialerProxy. dest must be the
// ORIGINAL target (domain preserved, not a resolved IP) so the fallback outbound
// can resolve/route it itself, unless passPrimaryConnAddress gives it the primary
// conn's address. conn is returned unchanged when none is configured, and for
// non-TCP conns: wrapping UDP would hide the *net.PacketConnWrapper that freedom
// needs for full-cone UDP.
func applyResponseFallback(ctx context.Context, dest net.Destination, sockopt *SocketConfig, conn net.Conn) net.Conn {
	if conn == nil || dest.Network != net.Network_TCP || sockopt == nil || sockopt.Fallback == nil || sockopt.Fallback.NoResponseFallbackDialerProxy == "" {
		return conn
	}
	maxBuf := int(sockopt.Fallback.MaxBufferSize)
	if maxBuf <= 0 {
		maxBuf = defaultFallbackBuffer
	}
	waitMs := time.Duration(sockopt.Fallback.WaitMs) * time.Millisecond
	return newFallbackConn(conn, dest, sockopt.Fallback.NoResponseFallbackDialerProxy, maxBuf, waitMs, sockopt.Fallback.PassPrimaryConnAddress, func(tag string, d net.Destination, cause error) (net.Conn, error) {
		return dialThroughFallbackTag(ctx, d, tag, cause)
	})
}

// fallbackConn sits directly on top of the dialed socket (below TLS and every
// finalmask). It buffers the request bytes; if the underlying conn ends (FIN/RST/
// error) or stays silent for waitMs before ANY byte is received, it re-dials dest
// through another outbound, replays the buffer, and swaps the underlying conn —
// transparently to everything above (finalmask, TLS, the proxy). A received byte
// (including a TLS ServerHello, since this is below TLS) commits the connection
// and disarms the fallback for good. No request byte need be sent first: a
// server-first protocol (an SMTP/IMAP/FTP banner) falls over too when the
// connection ends or waitMs passes before its first byte.
//
// Whichever of Read, Write and the waitMs timer first sees the primary fail makes
// the switch (fallOver), so a handshake that is still writing, such as a TLS
// ClientHello sent in finalmask fragments, falls over too. Reads and Writes wait
// while a switch is in flight, so every written byte is either in the replay or
// written to the fallback conn.
type fallbackConn struct {
	mu   sync.Mutex
	cond *sync.Cond // broadcast when a switch ends

	inner       net.Conn // current underlying conn: primary, then the fallback
	innerClosed bool     // fallOver closed inner (the primary) for its switch

	buf       []byte
	maxBuf    int
	armed     bool // still buffering; fallback still possible
	committed bool // a byte arrived, we fell over, or we gave up: no (further) fallback
	switching bool // a fallback dial and replay is in flight
	closed    bool

	dest         net.Destination
	tag          string
	dialOutbound func(tag string, dest net.Destination, cause error) (net.Conn, error)

	// primaryDest, when non-nil, replaces dest as the fallback dial target: it
	// is the primary conn's remote address (IP and port), captured when the
	// conn is wrapped (right after a successful dial), since RemoteAddr may be
	// unreliable on a conn that has already failed.
	primaryDest *net.Destination

	waitMs   time.Duration
	waitStop chan struct{}
	wsOnce   sync.Once
}

func newFallbackConn(conn net.Conn, dest net.Destination, tag string, maxBuf int, waitMs time.Duration, passPrimaryAddr bool, dialOutbound func(string, net.Destination, error) (net.Conn, error)) net.Conn {
	c := &fallbackConn{
		inner:        conn,
		maxBuf:       maxBuf,
		armed:        tag != "" && dialOutbound != nil,
		dest:         dest,
		tag:          tag,
		dialOutbound: dialOutbound,
		waitMs:       waitMs,
		waitStop:     make(chan struct{}),
	}
	c.cond = sync.NewCond(&c.mu)
	if passPrimaryAddr {
		if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && len(addr.IP) > 0 {
			d := net.DestinationFromAddr(addr)
			c.primaryDest = &d
		}
	}
	if c.armed && waitMs > 0 {
		go c.watchWait()
	}
	return c
}

func (c *fallbackConn) stopWait() { c.wsOnce.Do(func() { close(c.waitStop) }) }

// watchWait falls over when nothing has come back waitMs after the connection
// was established. Anchoring to connect time (not the first send) also covers
// server-first protocols, where no request byte is ever sent.
func (c *fallbackConn) watchWait() {
	t := time.NewTimer(c.waitMs)
	defer t.Stop()
	select {
	case <-t.C:
		c.fallOver(c.current(), errors.New("no response in ", c.waitMs))
	case <-c.waitStop:
	}
}

// fallOver moves the connection to the fallback outbound once failed (the conn
// the caller used) broke or timed out before any response byte. The first caller
// dials and replays while later ones wait for it. It reports whether the
// connection now runs on the fallback conn; cause is only logged.
func (c *fallbackConn) fallOver(failed net.Conn, cause error) bool {
	c.mu.Lock()
	for c.switching {
		c.cond.Wait()
	}
	if c.inner != failed {
		c.mu.Unlock()
		return true // another caller has switched already
	}
	if c.committed || !c.armed {
		c.committed = true // answered, closed, given up, or too large to replay
		c.mu.Unlock()
		c.stopWait()
		return false
	}
	c.switching = true
	c.innerClosed = true
	replay := c.buf
	c.mu.Unlock()
	c.stopWait()
	failed.Close() // a Read or Write still in the primary returns and waits for the switch

	target := c.dest
	if c.primaryDest != nil {
		target = *c.primaryDest
	}
	newConn, err := c.dialOutbound(c.tag, target, cause)
	if err == nil && len(replay) > 0 {
		if _, err = newConn.Write(replay); err != nil {
			newConn.Close()
		}
	}

	c.mu.Lock()
	switched := err == nil && !c.closed
	if switched {
		c.inner = newConn
		c.innerClosed = false
	} else if err == nil {
		newConn.Close() // Close was called during the switch
	}
	c.switching = false
	c.committed = true // one-shot: no further fallback on this conn
	c.armed = false
	c.buf = nil
	c.cond.Broadcast()
	c.mu.Unlock()
	return switched
}

func (c *fallbackConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	for c.switching {
		c.cond.Wait()
	}
	buffered, disarmed := false, false
	if c.armed && !c.committed {
		if len(c.buf)+len(p) > c.maxBuf {
			c.armed = false // request too large to replay; disarm fallback
			c.buf = nil
			disarmed = true
		} else {
			c.buf = append(c.buf, p...)
			buffered = true
		}
	}
	inner := c.inner
	c.mu.Unlock()
	if disarmed {
		c.stopWait() // nothing can follow the timer now, so it must not end the conn
	}

	n, err := inner.Write(p)
	if err != nil && buffered && c.fallOver(inner, errors.New("no response").Base(err)) {
		return len(p), nil // p is in the buffer replayed onto the fallback conn
	}
	return n, err
}

func (c *fallbackConn) Read(p []byte) (int, error) {
	for {
		c.mu.Lock()
		for c.switching {
			c.cond.Wait()
		}
		inner, committed := c.inner, c.committed
		c.mu.Unlock()
		if committed {
			return inner.Read(p)
		}
		n, err := inner.Read(p)
		if n > 0 {
			c.mu.Lock()
			for c.switching {
				c.cond.Wait()
			}
			switched := c.inner != inner
			if !switched && !c.committed {
				c.committed = true // the target answered: no fallback from now on
				c.armed = false
				c.buf = nil
			}
			c.mu.Unlock()
			if switched {
				continue // the fallback conn replays the request: read its stream from the start
			}
			c.stopWait()
			return n, err
		}
		if err == nil {
			return 0, nil
		}
		if !c.fallOver(inner, errors.New("no response").Base(err)) {
			return 0, err
		}
	}
}

func (c *fallbackConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.committed = true
	inner, innerClosed := c.inner, c.innerClosed
	c.mu.Unlock()
	c.stopWait()
	if innerClosed {
		return nil // a switch that ends after this closes its fallback conn
	}
	return inner.Close()
}

func (c *fallbackConn) current() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner
}

// RawConn is for tls.EmbedDecoy, which looks for the embed conn below.
func (c *fallbackConn) RawConn() net.Conn { return c.current() }

func (c *fallbackConn) LocalAddr() net.Addr  { return c.current().LocalAddr() }
func (c *fallbackConn) RemoteAddr() net.Addr { return c.current().RemoteAddr() }

func (c *fallbackConn) SetDeadline(t time.Time) error      { return c.current().SetDeadline(t) }
func (c *fallbackConn) SetReadDeadline(t time.Time) error  { return c.current().SetReadDeadline(t) }
func (c *fallbackConn) SetWriteDeadline(t time.Time) error { return c.current().SetWriteDeadline(t) }
