//go:build unix && !linux

package internet

import (
	"syscall"
	"time"
)

// waitSent gives the write's data 1 ms to leave the socket. This stack has no way to
// tell whether it has, so it reports true.
func waitSent(syscall.RawConn, uint64) bool {
	time.Sleep(time.Millisecond)
	return true
}
