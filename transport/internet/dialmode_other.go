//go:build !unix && !windows

package internet

import (
	"context"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/decoy"
)

func newEmbedConn(context.Context, net.Conn, *decoy.Option, func(context.Context) (net.Conn, error)) (net.Conn, error) {
	return nil, errors.New("Decoy222 embed: not supported on this OS")
}

// newDialModeConn is a no-op where the raw socket is unavailable: the "oob" and "ttl"
// dialModes stay legal values, but nothing is applied.
func newDialModeConn(conn net.Conn, _, _ []dialStep, _ bool) net.Conn {
	return conn
}
