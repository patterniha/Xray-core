//go:build linux

package internet

import "syscall"

// TCP states (include/net/tcp_states.h).
const (
	tcpStateEstablished = 1
	tcpStateCloseWait   = 8
)

// allAcked reports whether the peer has acknowledged everything sent so far: nothing is in
// flight and nothing is unsent (TCP_INFO; kernels before 4.6 don't fill in the unsent bytes).
// It also reports true where it can't tell and once the connection is no longer established.
// Its error is the conn's (e.g. closed).
func allAcked(raw syscall.RawConn, _ uint64) (bool, error) {
	info, err := getTCPInfo(raw)
	if err != nil || info == nil {
		return true, err
	}
	if info.State != tcpStateEstablished && info.State != tcpStateCloseWait {
		return true, nil
	}
	return info.Unacked == 0 && info.Notsent_bytes == 0, nil
}
