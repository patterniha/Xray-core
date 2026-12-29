//go:build !linux && !windows

package decoy

import (
	"context"
	"syscall"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

func newDecoyConn(context.Context, net.Conn, *decoyOption, []Controller) (net.Conn, error) {
	return nil, errors.New("Decoy222 works only on Linux, Android and Windows")
}

func Watch(_ context.Context, conn net.Conn, _ syscall.RawConn) net.Conn { return conn }

func MeasureHop(context.Context, net.Conn, *Option) int { return -1 }
