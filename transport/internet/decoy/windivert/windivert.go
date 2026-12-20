// Package windivert talks to the WinDivert kernel driver on Windows (amd64 and 386) without
// WinDivert.dll: the signed driver is embedded and installed on first use, and the DLL's
// calls are done here. Adapted from XTLS/Xray-core#6103.
//
// Open needs administrator rights. Upstream: https://github.com/basil00/WinDivert v2.2.2,
// redistributed under its LGPL v3 option; see assets/LICENSE.txt.
package windivert

import "encoding/binary"

// AssetVersion is the version of the embedded driver.
const AssetVersion = "2.2.2"

// MTUMax is WINDIVERT_MTU_MAX: a receive buffer this long holds any packet.
const MTUMax = 40 + 0xffff

// Address is a WINDIVERT_ADDRESS: an INT64 timestamp, then a UINT32 of bit fields (Layer:8,
// Event:8, Sniffed, Outbound, Loopback, Impostor, IPv6, IPChecksum, TCPChecksum, UDPChecksum,
// Reserved1:8), a reserved UINT32 and a 64-byte union.
type Address [80]byte

const (
	addrBits           = 8
	addrBitIPChecksum  = 21
	addrBitTCPChecksum = 22
)

func (a *Address) setBit(bit uint) {
	binary.LittleEndian.PutUint32(a[addrBits:], binary.LittleEndian.Uint32(a[addrBits:])|1<<bit)
}

// CalcChecksums fills in the IPv4 header checksum and the TCP checksum of an IPv4 or IPv6
// TCP packet without IPv6 extension headers, and marks them valid in addr, as
// WinDivertHelperCalcChecksums does.
func CalcChecksums(packet []byte, addr *Address) bool {
	if len(packet) < 20 {
		return false
	}
	var ipLen int
	var pseudo []byte
	switch packet[0] >> 4 {
	case 4:
		ipLen = int(packet[0]&15) * 4
		if ipLen < 20 || len(packet) < ipLen+20 || packet[9] != 6 {
			return false
		}
		packet[10], packet[11] = 0, 0
		binary.BigEndian.PutUint16(packet[10:], fold(sum(0, packet[:ipLen])))
		pseudo = append(append(make([]byte, 0, 12), packet[12:20]...), 0, 6, 0, 0)
		binary.BigEndian.PutUint16(pseudo[10:], uint16(len(packet)-ipLen))
	case 6:
		ipLen = 40
		if len(packet) < ipLen+20 || packet[6] != 6 {
			return false
		}
		pseudo = append(append(make([]byte, 0, 40), packet[8:40]...), 0, 0, 0, 0, 0, 0, 0, 6)
		binary.BigEndian.PutUint32(pseudo[32:], uint32(len(packet)-ipLen))
	default:
		return false
	}
	tcp := packet[ipLen:]
	tcp[16], tcp[17] = 0, 0
	binary.BigEndian.PutUint16(tcp[16:], fold(sum(sum(0, pseudo), tcp)))
	if packet[0]>>4 == 4 {
		addr.setBit(addrBitIPChecksum)
	}
	addr.setBit(addrBitTCPChecksum)
	return true
}

func sum(s uint32, b []byte) uint32 {
	for ; len(b) >= 2; b = b[2:] {
		s += uint32(b[0])<<8 | uint32(b[1])
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	return s
}

func fold(s uint32) uint16 {
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}
