//go:build linux

package internet

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// getTCPInfo reads the connection's TCP_INFO, a getsockopt that Android also allows apps
// (unlike the SIOCOUTQNSD ioctl). It returns nil if the stack refuses, and an error only
// when the conn itself is unusable (e.g. closed).
func getTCPInfo(raw syscall.RawConn) (*unix.TCPInfo, error) {
	var info *unix.TCPInfo
	if err := raw.Control(func(fd uintptr) {
		if v, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			info = v
		}
	}); err != nil {
		return nil, err
	}
	return info, nil
}

// waitSent gives the write's data 1 ms to leave the socket, then reports whether the
// send queue is empty of unsent data (TCP_INFO's notsent bytes, which kernels before 4.6
// don't fill in). If the check fails it reports true.
func waitSent(raw syscall.RawConn, _ uint64) bool {
	time.Sleep(time.Millisecond)
	info, err := getTCPInfo(raw)
	if err != nil || info == nil {
		return true // can't tell
	}
	return info.Notsent_bytes == 0
}
