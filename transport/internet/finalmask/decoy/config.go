package decoy

import (
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

func (c *Config) option() *decoyOption {
	o := &decoyOption{method: decoyMethod(c.Method), decoy: c.Sni}
	switch c.Drop {
	case Drop_TTL:
		o.drop = int(c.Ttl)
	case Drop_IP_OPTIONS:
		o.drop = decoyDropNoop
	}
	return o
}

func (c *Config) WrapConnClient(conn net.Conn, _ *net.Destination, _ *finalmask.Dialer) (net.Conn, error) {
	return newDecoyConn(conn, c.option())
}

func (c *Config) WrapConnServer(conn net.Conn) (net.Conn, error) {
	return conn, nil
}
