package windivert

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// A filter is what WinDivertHelperCompileFilter makes of a filter string: WINDIVERT_FILTER
// instructions of 24 bytes, a decision tree the driver walks. Each test jumps to success
// or failure, an instruction further on or the terminals ACCEPT and REJECT.
//
//	word 0 (LE): field:11 | test:5 | success:16
//	word 1 (LE): failure:16 | neg:1 | reserved:15
//	words 2..5:  arg[4]
const (
	filterInstBytes = 24
	filterMaxInsts  = 256

	fieldZero             = 0
	fieldOutbound         = 2
	fieldIP               = 5
	fieldIPv6             = 6
	fieldTCP              = 8
	fieldIPDstAddr        = 22
	fieldIPv6DstAddr      = 29
	fieldTCPSrcPort       = 38
	fieldTCPDstPort       = 39
	fieldTCPPayloadLength = 52

	testEQ = 0
	testGT = 4

	resultAccept uint16 = 0x7ffe
	resultReject uint16 = 0x7fff
)

// The filter flags go with the filter to IOCTL_WINDIVERT_STARTUP: what packets it can match.
const (
	filterFlagOutbound uint64 = 0x0020
	filterFlagIP       uint64 = 0x0040
	filterFlagIPv6     uint64 = 0x0080
)

type filterInst struct {
	field uint16
	test  uint8
	arg   [4]uint32
}

// Filter is a filter for Open; the zero value matches nothing.
type Filter struct {
	insts []filterInst
	flags uint64
}

// RejectAll matches nothing: an Open with it only loads the driver.
func RejectAll() *Filter { return &Filter{} }

// OutboundTCPPayload matches the outbound TCP packets with a payload from local port src
// to dst: "outbound and tcp.PayloadLength > 0 and ip.DstAddr == dst.Addr and
// tcp.DstPort == dst.Port and tcp.SrcPort == src", ipv6.DstAddr for an IPv6 dst.
func OutboundTCPPayload(dst netip.AddrPort, src uint16) (*Filter, error) {
	if !dst.IsValid() {
		return nil, errors.New("windivert: filter: invalid address")
	}
	f := &Filter{flags: filterFlagOutbound}
	f.add(fieldOutbound, testEQ, 1)
	if ip := dst.Addr().Unmap(); ip.Is4() {
		f.flags |= filterFlagIP
		f.add(fieldIP, testEQ, 1)
		f.add(fieldTCP, testEQ, 1)
		b := ip.As4()
		// as an IPv4-mapped IPv6 address, which the driver compares
		f.insts = append(f.insts, filterInst{field: fieldIPDstAddr, test: testEQ, arg: [4]uint32{binary.BigEndian.Uint32(b[:]), 0xffff}})
	} else {
		f.flags |= filterFlagIPv6
		f.add(fieldIPv6, testEQ, 1)
		f.add(fieldTCP, testEQ, 1)
		b := ip.As16()
		// the last 32 bits first, as the DLL parses an IPv6 address
		f.insts = append(f.insts, filterInst{field: fieldIPv6DstAddr, test: testEQ, arg: [4]uint32{
			binary.BigEndian.Uint32(b[12:]), binary.BigEndian.Uint32(b[8:]), binary.BigEndian.Uint32(b[4:]), binary.BigEndian.Uint32(b[0:]),
		}})
	}
	f.add(fieldTCPDstPort, testEQ, uint32(dst.Port()))
	f.add(fieldTCPSrcPort, testEQ, uint32(src))
	f.add(fieldTCPPayloadLength, testGT, 0)
	return f, nil
}

func (f *Filter) add(field uint16, test uint8, arg uint32) {
	f.insts = append(f.insts, filterInst{field: field, test: test, arg: [4]uint32{arg}})
}

// encode chains the tests with AND: a failure rejects, the last success accepts.
func (f *Filter) encode() ([]byte, uint64, error) {
	if len(f.insts) == 0 {
		return encodeInst(filterInst{field: fieldZero, test: testEQ}, resultReject, resultReject), 0, nil
	}
	if len(f.insts) >= filterMaxInsts {
		return nil, 0, errors.New("windivert: filter too long")
	}
	b := make([]byte, 0, filterInstBytes*len(f.insts))
	for i, inst := range f.insts {
		success := uint16(i + 1)
		if i == len(f.insts)-1 {
			success = resultAccept
		}
		b = append(b, encodeInst(inst, success, resultReject)...)
	}
	return b, f.flags, nil
}

func encodeInst(inst filterInst, success, failure uint16) []byte {
	b := make([]byte, filterInstBytes)
	binary.LittleEndian.PutUint32(b[0:], uint32(inst.field&0x7ff)|uint32(inst.test&0x1f)<<11|uint32(success)<<16)
	binary.LittleEndian.PutUint32(b[4:], uint32(failure))
	for i, a := range inst.arg {
		binary.LittleEndian.PutUint32(b[8+4*i:], a)
	}
	return b
}
