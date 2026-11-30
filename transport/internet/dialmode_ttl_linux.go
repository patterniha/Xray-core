//go:build linux

package internet

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// waitSent gives the write's data 1 ms to leave the socket, then reports whether the
// send queue is empty of unsent data (SIOCOUTQNSD). If the check fails it reports true.
func waitSent(raw syscall.RawConn, _ uint64) bool {
	time.Sleep(time.Millisecond)
	var unsent int
	var err error
	if cerr := raw.Control(func(fd uintptr) {
		unsent, err = unix.IoctlGetInt(int(fd), unix.SIOCOUTQNSD)
	}); cerr != nil || err != nil {
		return true // can't tell
	}
	return unsent == 0
}
