//go:build unix || windows

package internet

var (
	NewEmbedConn = newEmbedConn
	GetSocketTTL = getSocketTTL
)
