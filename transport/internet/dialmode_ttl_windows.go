//go:build windows

package internet

import (
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ttlSockopt returns the socket option that holds the TTL for the remote IP family: the
// IPv4 TTL, or the IPv6 unicast hop limit.
func ttlSockopt(ipv6 bool) (level, opt int) {
	if ipv6 {
		return windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS
	}
	return windows.IPPROTO_IP, windows.IP_TTL
}

func getSocketTTL(raw syscall.RawConn, ipv6 bool) (int, error) {
	level, opt := ttlSockopt(ipv6)
	var ttl int
	var err error
	if cerr := raw.Control(func(fd uintptr) {
		ttl, err = windows.GetsockoptInt(windows.Handle(fd), level, opt)
	}); cerr != nil {
		return 0, cerr
	}
	return ttl, err
}

func setSocketTTL(raw syscall.RawConn, ipv6 bool, ttl int) error {
	level, opt := ttlSockopt(ipv6)
	var err error
	if cerr := raw.Control(func(fd uintptr) {
		err = windows.SetsockoptInt(windows.Handle(fd), level, opt, ttl)
	}); cerr != nil {
		return cerr
	}
	return err
}

// sioTCPInfo is SIO_TCP_INFO (_WSAIORW(IOC_VENDOR, 39)), available since Windows 10 1703.
const sioTCPInfo = 0xD8000027

// tcpInfoV0 is TCP_INFO_v0 from mstcpip.h.
type tcpInfoV0 struct {
	State             uint32
	Mss               uint32
	ConnectionTimeMs  uint64
	TimestampsEnabled bool
	RttUs             uint32
	MinRttUs          uint32
	BytesInFlight     uint32
	Cwnd              uint32
	SndWnd            uint32
	RcvWnd            uint32
	RcvBuf            uint32
	BytesOut          uint64
	BytesIn           uint64
	BytesReordered    uint32
	BytesRetrans      uint32
	FastRetrans       uint32
	DupAcksIn         uint32
	TimeoutEpisodes   uint32
	SynRetrans        uint8
}

// getTCPInfo reads the connection's TCP_INFO_v0 (SIO_TCP_INFO). It returns nil where the
// stack doesn't support it (before Windows 10 1703), and an error only when the conn itself
// is unusable (e.g. closed).
func getTCPInfo(raw syscall.RawConn) (*tcpInfoV0, error) {
	var info tcpInfoV0
	var err error
	if cerr := raw.Control(func(fd uintptr) {
		var version uint32 // TCP_INFO_v0
		var returned uint32
		err = windows.WSAIoctl(windows.Handle(fd), sioTCPInfo,
			(*byte)(unsafe.Pointer(&version)), uint32(unsafe.Sizeof(version)),
			(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)),
			&returned, nil, 0)
	}); cerr != nil {
		return nil, cerr
	}
	if err != nil {
		return nil, nil
	}
	return &info, nil
}

// waitSent gives the write's data 1 ms to leave the socket, then reports whether the stack
// has transmitted the first sent bytes of the connection (BytesOut minus retransmitted
// bytes, from SIO_TCP_INFO). Where SIO_TCP_INFO fails (before Windows 10 1703) it reports
// true.
func waitSent(raw syscall.RawConn, sent uint64) bool {
	time.Sleep(time.Millisecond)
	info, err := getTCPInfo(raw)
	if err != nil || info == nil {
		return true // can't tell
	}
	return info.BytesOut >= sent+uint64(info.BytesRetrans)
}
