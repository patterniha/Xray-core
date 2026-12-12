package decoy

import (
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

func (c *Config) option() *decoyOption {
	return &decoyOption{method: decoyMethod(c.Method), decoy: c.Sni, mode: dropMode(c.Drop), ttl: int(c.Ttl), noopFallback: c.NoopFallback}
}

func (c *Config) WrapConnClient(conn net.Conn, _ *net.Destination, _ *finalmask.Dialer) (net.Conn, error) {
	return newDecoyConn(conn, c.option())
}

func (c *Config) WrapConnServer(conn net.Conn) (net.Conn, error) {
	return conn, nil
}
