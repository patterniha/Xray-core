//go:build !unix && !windows

package internet

import "github.com/xtls/xray-core/common/net"

// newDialModeConn is a no-op where the raw socket is unavailable: the "oob" and "ttl"
// dialModes stay legal values, but nothing is applied.
func newDialModeConn(conn net.Conn, _, _ []dialStep, _ bool) net.Conn {
	return conn
}
