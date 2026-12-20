//go:build windows

package decoy

import (
	"context"
	"encoding/binary"
	goerrors "errors"
	"fmt"
	"runtime"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/decoy/windivert"
	"golang.org/x/sys/windows"
)

const (
	divertWait = time.Second
	// every path carries a packet this long (the IPv6 minimum MTU)
	divertSafeLength = 1280
	tcpMD5Option     = 19
)

var divertErrors = map[windows.Errno]string{
	windows.ERROR_INVALID_IMAGE_HASH:         "the WinDivert driver has no valid signature",
	windows.ERROR_SERVICE_DISABLED:           "the WinDivert driver service is disabled",
	windows.ERROR_DRIVER_FAILED_PRIOR_UNLOAD: "another version of the WinDivert driver is loaded",
	windows.ERROR_DRIVER_BLOCKED:             "the WinDivert driver is blocked by security software",
	windows.EPT_S_NOT_REGISTERED:             "the Base Filtering Engine service is disabled",
}

// a driver that fails to load is not tried again: xray then works without it until restarted
var divertReady = sync.OnceValue(func() bool {
	ctx := context.Background()
	// the embedded drivers: no arm64 one
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "386" {
		errors.LogDebug(ctx, "Decoy222: no WinDivert driver for ", runtime.GOARCH, ", using the TransmitFile method instead")
		return false
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		errors.LogDebug(ctx, "Decoy222: WinDivert needs xray to run as administrator, using the TransmitFile method instead")
		return false
	}
	// matches nothing: only loads the driver
	h, err := openDivert(windivert.RejectAll())
	if err != nil {
		errors.LogWarning(ctx, "Decoy222: WinDivert did not start (", err, "), using the TransmitFile method instead")
		return false
	}
	h.Close()
	errors.LogInfo(ctx, "Decoy222: using WinDivert ", windivert.AssetVersion)
	return true
})

func openDivert(f *windivert.Filter) (*windivert.Handle, error) {
	h, err := windivert.Open(f)
	if err == nil {
		return h, nil
	}
	for code, why := range divertErrors {
		if goerrors.Is(err, code) {
			return nil, fmt.Errorf("%s: %w", why, err)
		}
	}
	return nil, err
}

type divertPacket struct {
	data    []byte
	addr    windivert.Address
	ip, tcp int
	// where its payload starts in the bytes written
	at int
}

func (p *divertPacket) inject(h *windivert.Handle) error {
	if err := h.Send(p.data, &p.addr); err != nil {
		return fmt.Errorf("WinDivert send failed: %w", err)
	}
	return nil
}

func packetHeaders(b []byte) (ip, tcp int, ok bool) {
	if len(b) < 40 {
		return 0, 0, false
	}
	switch b[0] >> 4 {
	case 4:
		ip, ok = int(b[0]&15)*4, b[9] == 6
	case 6:
		ip, ok = 40, b[6] == 6
	}
	if !ok || ip < 20 || len(b) < ip+20 {
		return 0, 0, false
	}
	tcp = int(b[ip+12]>>4) * 4
	return ip, tcp, tcp >= 20 && len(b) >= ip+tcp
}

// fakes copies p's headers around its share of decoy and makes the server, or the path,
// drop it. A drop that lengthens a packet which may fill the MTU already gives two.
func (p *divertPacket) fakes(decoy []byte, drop decoyDrop) ([]*divertPacket, error) {
	n := len(p.data) - p.ip - p.tcp
	if p.at < 0 || p.at+n > len(decoy) {
		return nil, fmt.Errorf("a packet outside the ClientHello")
	}
	payload := decoy[p.at : p.at+n]
	extra := 0
	switch drop.kind {
	case dropOptions:
		extra = len(ipOptionNops)
	case dropMD5:
		extra = 20
	}
	cut := n
	if over := len(p.data) + extra - max(len(p.data), divertSafeLength); over > 0 {
		cut = n - over
	}
	if cut <= 0 {
		return nil, fmt.Errorf("%v does not fit the packet", drop)
	}
	var out []*divertPacket
	for from, to := 0, cut; from < n; from, to = to, n {
		f, err := p.fake(payload[from:to], uint32(from), drop)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func (p *divertPacket) fake(payload []byte, shift uint32, drop decoyDrop) (*divertPacket, error) {
	v4 := p.data[0]>>4 == 4
	f := append(make([]byte, 0, len(p.data)+24), p.data[:p.ip]...)
	if drop.kind == dropOptions {
		if !v4 || p.ip >= 60 {
			return nil, fmt.Errorf("no room for IP options")
		}
		f = append(f, ipOptionNops...)
		f[0]++
	}
	t := len(f)
	f = append(f, p.data[p.ip:p.ip+p.tcp]...)
	binary.BigEndian.PutUint32(f[t+4:], binary.BigEndian.Uint32(f[t+4:])+shift)
	if drop.kind == dropMD5 {
		if p.tcp > 40 {
			return nil, fmt.Errorf("no room for the TCP MD5 option")
		}
		f = append(append(f, 1, 1, tcpMD5Option, 18), make([]byte, 16)...)
		f[t+12] += 5 << 4
	}
	f = append(f, payload...)
	if v4 {
		putU16(f, 2, len(f))
		// the real packet's id on the decoy too is a known tell; Windows numbers a zero id
		// itself (seen in a capture)
		putU16(f, 4, 0)
		if drop.kind == dropTTL {
			f[8] = byte(drop.ttl)
		}
	} else {
		putU16(f, 4, len(f)-40)
		if drop.kind == dropTTL {
			f[7] = byte(drop.ttl)
		}
	}
	out := &divertPacket{data: f, addr: p.addr}
	if !windivert.CalcChecksums(f, &out.addr) {
		return nil, fmt.Errorf("no checksum for the decoy packet")
	}
	return out, nil
}

// divertSend writes real, takes its packets off the wire, and sends for each one a decoy
// packet with the same headers first. queued false means nothing was sent.
func (c *decoyConn) divertSend(real, decoy []byte, drop decoyDrop) (queued bool, err error) {
	local, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok {
		return false, fmt.Errorf("no local TCP address")
	}
	filter, err := windivert.OutboundTCPPayload(c.addr.AddrPort(), uint16(local.Port))
	if err != nil {
		return false, fmt.Errorf("WinDivert: %w", err)
	}
	h, err := openDivert(filter)
	if err != nil {
		return false, fmt.Errorf("WinDivert: %w", err)
	}
	defer h.Close()
	if _, err := c.Conn.Write(real); err != nil {
		return true, err
	}
	var packets []*divertPacket
	have, whole := 0, true
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, windivert.MTUMax)
		var base uint32
		for have < len(real) {
			p := &divertPacket{}
			n, err := h.Recv(buf, &p.addr)
			if err != nil {
				return
			}
			p.data = append([]byte(nil), buf[:n]...)
			// kept even when odd: every packet taken goes back on the wire
			packets = append(packets, p)
			if p.ip, p.tcp, whole = packetHeaders(p.data); !whole {
				return
			}
			seq := binary.BigEndian.Uint32(p.data[p.ip+4:])
			if len(packets) == 1 {
				base = seq
			}
			p.at = int(int32(seq - base))
			have += len(p.data) - p.ip - p.tcp
		}
	}()
	select {
	case <-done:
	case <-time.After(divertWait):
	}
	_ = h.ShutdownRecv()
	<-done
	// from here the real bytes are on their way whatever happens to the decoy
	if len(packets) == 0 {
		return true, noDecoy(fmt.Sprintf("WinDivert saw no packet within %v (another WinDivert program?)", divertWait))
	}
	var fakes []*divertPacket
	if !whole || have != len(real) {
		err = noDecoy(fmt.Sprintf("WinDivert saw %d of %d bytes", have, len(real)))
	} else {
		for _, p := range packets {
			f, ferr := p.fakes(decoy, drop)
			if ferr != nil {
				fakes, err = nil, noDecoy(ferr.Error())
				break
			}
			fakes = append(fakes, f...)
		}
	}
	for _, p := range append(fakes, packets...) {
		if ierr := p.inject(h); ierr != nil && err == nil {
			err = noDecoy(ierr.Error())
		}
	}
	return true, err
}
