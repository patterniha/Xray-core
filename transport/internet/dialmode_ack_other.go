//go:build unix && !linux && !darwin

package internet

import "syscall"

// allAcked can't tell on this stack, so it always reports true and urgent writes go out
// without waiting.
func allAcked(syscall.RawConn, uint64) (bool, error) {
	return true, nil
}
