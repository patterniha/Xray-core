//go:build !linux

package decoy

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

func newDecoyConn(net.Conn, *decoyOption) (net.Conn, error) {
	return nil, errors.New("finalmask decoy works only on Linux and Android")
}
