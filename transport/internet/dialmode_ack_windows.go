//go:build windows

package internet

import "syscall"

// TCP states (TCPSTATE in mstcpip.h).
const (
	tcpStateEstablished = 4
	tcpStateCloseWait   = 7
)

// allAcked reports whether the peer has acknowledged everything sent so far: every sent byte
// has gone out and none is in flight (SIO_TCP_INFO). It also reports true where it can't tell
// (before Windows 10 1703) and once the connection is no longer established. Its error is
// the conn's (e.g. closed).
func allAcked(raw syscall.RawConn, sent uint64) (bool, error) {
	info, err := getTCPInfo(raw)
	if err != nil || info == nil {
		return true, err
	}
	if info.State != tcpStateEstablished && info.State != tcpStateCloseWait {
		return true, nil
	}
	return info.BytesInFlight == 0 && info.BytesOut >= sent+uint64(info.BytesRetrans), nil
}
