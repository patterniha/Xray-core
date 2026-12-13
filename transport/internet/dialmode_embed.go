//go:build unix || windows

package internet

import (
	"bytes"
	"context"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/decoy"
)

// embedConn serves "Decoy222.embed": the TLS layer puts EmbeddedDecoy in an extension of
// its ClientHello, and the first write sends the bytes before it with a low TTL, as two TLS
// records cut inside the server name.
type embedConn struct {
	net.Conn
	decoy  []byte
	ttl    int
	ipv6   bool
	strict bool
	done   bool
}

func newEmbedConn(conn net.Conn, opt *decoy.Option) (net.Conn, error) {
	hello, err := opt.EmbedHello()
	if err != nil {
		return nil, err
	}
	return &embedConn{Conn: conn, decoy: hello, ttl: opt.EmbedTTL(), ipv6: addrIsIPv6(conn.RemoteAddr()), strict: opt.Strict()}, nil
}

func (c *embedConn) EmbeddedDecoy() []byte { return c.decoy }

func (c *embedConn) TcpMaskConn() {}

func (c *embedConn) RawConn() net.Conn { return c.Conn }

func (c *embedConn) Splice() bool { return true }

func (c *embedConn) SyscallConn() (syscall.RawConn, error) {
	if sc, ok := c.Conn.(syscall.Conn); ok {
		return sc.SyscallConn()
	}
	return nil, errors.New("embedConn: underlying connection is not a syscall.Conn")
}

func (c *embedConn) unchanged(p []byte, why string) (int, error) {
	if c.strict {
		return 0, errors.New("Decoy222 embed strict: ", why)
	}
	errors.LogWarning(context.Background(), "Decoy222 embed: ", why, ", sent unchanged")
	return c.Conn.Write(p)
}

func (c *embedConn) Write(p []byte) (int, error) {
	if c.done {
		return c.Conn.Write(p)
	}
	c.done = true
	whole := len(p)
	if split := decoy.SplitName(p); split != nil {
		p = split
	}
	at := bytes.Index(p, c.decoy)
	if at <= 0 {
		return c.unchanged(p, "the first write carries no decoy (needs TLS or REALITY with a uTLS fingerprint, whole in one write)")
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return c.unchanged(p, err.Error())
	}
	def, err := getSocketTTL(raw, c.ipv6)
	if err == nil {
		err = setSocketTTL(raw, c.ipv6, c.ttl)
	}
	if err != nil {
		return c.unchanged(p, "can't set the TTL: "+err.Error())
	}
	_, err = c.Conn.Write(p[:at])
	time.Sleep(time.Millisecond)
	if rerr := setSocketTTL(raw, c.ipv6, def); rerr != nil {
		return 0, rerr
	}
	if err != nil {
		return 0, err
	}
	if _, err := c.Conn.Write(p[at:]); err != nil {
		return 0, err
	}
	return whole, nil
}
