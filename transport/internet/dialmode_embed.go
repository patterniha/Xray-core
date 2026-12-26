//go:build unix || windows

package internet

import (
	"bytes"
	"context"
	"syscall"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/decoy"
)

// embedConn sends the first ClientHello in two parts: up to the decoy that tls.EmbedDecoy
// put inside it with a low TTL, so it dies on the way and the decoy leads until the kernel
// retransmits that part.
type embedConn struct {
	net.Conn
	ctx           context.Context
	name          string
	decoy         []byte
	ttl           int
	ipv6          bool
	strict        bool
	helloSent     bool
	handshakeDone bool
}

func newEmbedConn(ctx context.Context, conn net.Conn, opt *decoy.Option) (net.Conn, error) {
	return &embedConn{Conn: conn, ctx: ctx, name: opt.EmbedName(), ttl: opt.EmbedTTL(), ipv6: addrIsIPv6(conn.RemoteAddr()), strict: opt.Strict()}, nil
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
	defaultTTL, err := getSocketTTL(raw, c.ipv6)
	if err == nil {
		err = setSocketTTL(raw, c.ipv6, c.ttl)
	}
	if err != nil {
		return c.withoutDecoy(p, n, "can't set the TTL: "+err.Error())
	}
	decoy.CloseSilent(c.ctx, c.Conn, raw)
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
