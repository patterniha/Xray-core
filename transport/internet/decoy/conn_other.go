//go:build !linux

package decoy

import (
	"context"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

func newDecoyConn(context.Context, net.Conn, *decoyOption, []Controller) (net.Conn, error) {
	return nil, errors.New("Decoy222 works only on Linux and Android")
}

func MeasureHop(context.Context, net.Conn) int { return -1 }
