//go:build darwin

package internet

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// TCP states (netinet/tcp_fsm.h).
const (
	tcpStateEstablished = 4
	tcpStateCloseWait   = 5
)

// allAcked reports whether the peer has acknowledged everything sent so far: the send buffer,
// which keeps data until it is acknowledged, is empty (TCP_CONNECTION_INFO). It also reports
// true where it can't tell and once the connection is no longer established. Its error is the
// conn's (e.g. closed).
func allAcked(raw syscall.RawConn, _ uint64) (bool, error) {
	var info *unix.TCPConnectionInfo
	if err := raw.Control(func(fd uintptr) {
		if v, err := unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO); err == nil {
			info = v
		}
	}); err != nil || info == nil {
		return true, err
	}
	if info.State != tcpStateEstablished && info.State != tcpStateCloseWait {
		return true, nil
	}
	return info.Snd_sbbytes == 0, nil
}
