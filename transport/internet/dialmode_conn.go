//go:build unix || windows

package internet

import (
	"context"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// dialModeConn is the final writer of a dialed TCP connection with "oob" and/or "ttl"
// dialMode options. It is the innermost writer (finalmask masks such as fragment sit
// above it), and each of its first writes gets the oob step and the ttl step at that
// write's position:
//   - a ttl step sends the write with that TTL and restores the default TTL 1 ms later,
//     once the data has normally left the socket, so only this write uses it and
//     retransmissions don't;
//   - an oob step appends its byte and sends the write as TCP urgent (out-of-band) data.
//     A peer that handles urgent data drops the extra byte back out of the stream, while
//     a middlebox that mishandles the urgent pointer desyncs on those segments (e.g. a
//     TLS ClientHello). A zero-length urgent write still counts: it sends its byte on
//     its own, ahead of any real data. An urgent write that follows an earlier one first
//     waits until the peer has acknowledged everything sent so far (see waitAcked).
//
// Writes past both lists go straight to the underlying connection.
type dialModeConn struct {
	net.Conn

	oob  []dialStep
	ttl  []dialStep
	ipv6 bool // the remote IP family, which decides the socket option that holds the TTL

	idx        int
	n          int    // the number of leading writes that have a step: max(len(oob), len(ttl))
	defTTL     int    // the connection's TTL before the first ttl step; -1 until read
	sent       uint64 // bytes sent by the leading writes so far (for waitSent and allAcked)
	urgentSent bool   // a leading write has gone out as urgent data

	// writeDeadline is the write deadline in Unix nanoseconds (0 for none), kept for
	// waitAcked, which waits outside any socket call.
	writeDeadline atomic.Int64
}

func newDialModeConn(conn net.Conn, oob, ttl []dialStep, ipv6 bool) net.Conn {
	return &dialModeConn{Conn: conn, oob: oob, ttl: ttl, ipv6: ipv6, n: max(len(oob), len(ttl)), defTTL: -1}
}

// stepAt returns the value of the step at write i, and whether there is one that does
// something (not past the list, not a passthrough).
func stepAt(steps []dialStep, i int) (byte, bool) {
	if i >= len(steps) || steps[i].passthrough {
		return 0, false
	}
	return steps[i].v, true
}

func (c *dialModeConn) Write(p []byte) (int, error) {
	if c.idx >= c.n {
		return c.Conn.Write(p)
	}
	i := c.idx
	c.idx++
	oobByte, urgent := stepAt(c.oob, i)
	ttl, setTTL := stepAt(c.ttl, i)
	if !urgent && !setTTL {
		n, err := c.Conn.Write(p)
		c.sent += uint64(n)
		return n, err
	}

	var raw syscall.RawConn
	if sc, ok := c.Conn.(syscall.Conn); ok {
		raw, _ = sc.SyscallConn()
	}
	if raw == nil {
		if setTTL {
			return 0, errors.New("dialMode ttl: the connection has no socket")
		}
		return c.Conn.Write(p)
	}

	if urgent && c.urgentSent {
		if err := c.waitAcked(raw); err != nil {
			// Nothing was sent, so a retry (e.g. with a later deadline) gets this write's steps.
			c.idx = i
			return 0, err
		}
	}

	if setTTL {
		if c.defTTL < 0 {
			def, err := getSocketTTL(raw, c.ipv6)
			if err != nil {
				return 0, errors.New("dialMode ttl: failed to read the TTL").Base(err)
			}
			c.defTTL = def
		}
		if err := setSocketTTL(raw, c.ipv6, int(ttl)); err != nil {
			return 0, errors.New("dialMode ttl: failed to set the TTL").Base(err)
		}
	}

	var n int
	var err error
	if urgent {
		n, err = c.writeOOB(raw, p, oobByte)
	} else {
		n, err = c.Conn.Write(p)
		c.sent += uint64(n)
	}

	if setTTL {
		// Keep this write's TTL for 1 ms, so its data leaves the socket with it, then go back
		// to the default, so that later writes and every retransmission use the default TTL.
		if !waitSent(raw, c.sent) {
			errors.LogWarning(context.Background(), "dialMode ttl: data not sent yet 1ms after the write, restoring the default TTL anyway")
		}
		if rerr := setSocketTTL(raw, c.ipv6, c.defTTL); rerr != nil && err == nil {
			err = errors.New("dialMode ttl: failed to restore the TTL").Base(rerr)
		}
	}
	return n, err
}

// writeOOB appends oobByte to p and sends it as TCP urgent data.
func (c *dialModeConn) writeOOB(raw syscall.RawConn, p []byte, oobByte byte) (int, error) {
	data := make([]byte, len(p)+1)
	copy(data, p)
	data[len(p)] = oobByte

	var sent int
	var sendErr error
	ctrlErr := raw.Write(func(fd uintptr) bool {
		n, e := sendOOB(fd, data)
		if e == syscall.EAGAIN || e == syscall.EWOULDBLOCK {
			return false // socket not writable yet; wait and send again
		}
		sent, sendErr = n, e
		return true
	})
	if ctrlErr != nil {
		return 0, ctrlErr
	}
	if sendErr != nil {
		return 0, sendErr
	}
	c.sent += uint64(sent)
	c.urgentSent = true
	if sent < len(data) {
		// The kernel marks the last byte it took as urgent, so after a short send that is a
		// payload byte, which the peer drops from the stream. Sending the rest can't repair
		// that, so fail the write instead of going on with a corrupted stream.
		return min(sent, len(p)), errors.New("dialMode oob: short urgent send, ", sent, " of ", len(data), " bytes")
	}
	// The extra urgent byte is ours, so never report it as the caller's.
	return len(p), nil
}

// waitAcked waits, before another urgent write, until the peer has acknowledged everything
// sent so far. The peer keeps one urgent mark: if a newer urgent byte arrives before the
// program there has read up to the older one (sent just before it, or lost and not yet
// retransmitted), the mark moves on and the older byte stays in the stream as data. After the
// acknowledgment the newer byte arrives about a round trip after the older one, which is
// enough unless the program is further behind than that.
//
// It checks every 30 ms, for at most 5 s: without the acknowledgment by then, the peer or the
// path has stopped answering, and it fails. It also fails when the write deadline passes or
// the conn is closed, and it ends at once where the stack can't tell or when the connection
// is no longer established (the send then reports the error).
func (c *dialModeConn) waitAcked(raw syscall.RawConn) error {
	const interval, limit = 30 * time.Millisecond, 5 * time.Second
	end := time.Now().Add(limit)
	for {
		acked, err := allAcked(raw, c.sent)
		if err != nil || acked {
			return err
		}
		now := time.Now()
		sleep := min(interval, end.Sub(now))
		if d := c.writeDeadline.Load(); d != 0 {
			if now.UnixNano() >= d {
				return os.ErrDeadlineExceeded
			}
			sleep = min(sleep, time.Duration(d-now.UnixNano()))
		}
		if sleep <= 0 { // the limit has passed
			return errors.New("dialMode oob: no acknowledgment from the peer in ", limit)
		}
		time.Sleep(sleep)
	}
}

// SetDeadline and SetWriteDeadline also bound waitAcked.
func (c *dialModeConn) SetDeadline(t time.Time) error {
	c.storeWriteDeadline(t)
	return c.Conn.SetDeadline(t)
}

func (c *dialModeConn) SetWriteDeadline(t time.Time) error {
	c.storeWriteDeadline(t)
	return c.Conn.SetWriteDeadline(t)
}

func (c *dialModeConn) storeWriteDeadline(t time.Time) {
	var d int64
	if !t.IsZero() {
		d = t.UnixNano()
	}
	c.writeDeadline.Store(d)
}

// SyscallConn keeps the read side's readv fast path working (buf.NewReader checks for it).
func (c *dialModeConn) SyscallConn() (syscall.RawConn, error) {
	if sc, ok := c.Conn.(syscall.Conn); ok {
		return sc.SyscallConn()
	}
	return nil, errors.New("dialModeConn: underlying connection is not a syscall.Conn")
}
