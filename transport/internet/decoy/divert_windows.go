//go:build windows

package decoy

import (
	"context"
	"encoding/binary"
	goerrors "errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/decoy/windivert"
	"golang.org/x/sys/windows"
)

const (
	divertWait = time.Second
	// between the decoy and the rest: a firewall that handles the rest first blocks the
	// connection, up to 2% of them when it follows at once
	divertPause = 30 * time.Millisecond
	resendPoll  = 30 * time.Millisecond
	// every path carries a packet this long (the IPv6 minimum MTU)
	divertSafeLength = 1280
	tcpSACKOption    = 5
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

func (p *divertPacket) seq() uint32 { return binary.BigEndian.Uint32(p.data[p.ip+4:]) }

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

// divertSend writes real, takes its packets off the wire, and sends a decoy packet with the
// same headers in place of each one. The real packets go out once the server's SACK of the
// bytes that follow shows them missing. queued false means nothing was sent.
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
			// kept even when odd: without a decoy every packet taken goes back on the wire
			packets = append(packets, p)
			if p.ip, p.tcp, whole = packetHeaders(p.data); !whole {
				return
			}
			if len(packets) == 1 {
				base = p.seq()
			}
			p.at = int(int32(p.seq() - base))
			have += len(p.data) - p.ip - p.tcp
		}
	}()
	select {
	case <-done:
	case <-time.After(divertWait):
	}
	_ = h.ShutdownRecv()
	<-done
	// from here TCP delivers the real bytes whatever happens to the decoy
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
	for _, p := range fakes {
		if ierr := p.inject(h); ierr != nil {
			err = noDecoy(ierr.Error())
			break
		}
	}
	if err != nil {
		// no SACK to wait for without a whole decoy
		for _, p := range packets {
			_ = p.inject(h)
		}
		return true, err
	}
	c.resendFirst(filter, uint16(local.Port), packets, fakes)
	time.Sleep(divertPause)
	return true, nil
}

// isSACK: p is an ACK with a SACK and nothing else.
func (p *divertPacket) isSACK() bool {
	// the last three flags are RST, SYN and FIN
	if len(p.data) != p.ip+p.tcp || p.data[p.ip+13]&7 != 0 {
		return false
	}
	for o := p.data[p.ip+20:]; len(o) > 1 && o[0] != 0; {
		switch o[0] {
		case tcpSACKOption:
			return true
		case 1:
			o = o[1:]
		default:
			o = o[min(max(int(o[1]), 2), len(o)):]
		}
	}
	return false
}

// resendFirst sends packets, the first part, when the server's SACK shows them missing. That
// SACK stays hidden from Windows, which would count a loss and then upload slowly.
//
// Windows still resends by its timer. It fills up the last packet of the first part to a full
// one with bytes that follow, which the server has, so that packet goes out as it was. When
// the server's ACK stops there, those are missing too: Windows takes them for resent, so they
// go out from here.
//
// As long as the server stays silent the decoy may be lost, so fakes, its packets, go out
// again: some firewalls hold back the rest until the missing bytes come.
func (c *decoyConn) resendFirst(filter *windivert.Filter, port uint16, packets, fakes []*divertPacket) {
	before := connInfo(c.raw)
	last := packets[len(packets)-1]
	n := len(last.data) - last.ip - last.tcp
	// more than one packet when the adapter does the splitting: too long to send from here
	if before == nil || n > int(before.Mss) {
		return
	}
	var real []*divertPacket
	for _, p := range packets {
		r, err := p.fake(p.data[p.ip+p.tcp:], 0, decoyDrop{})
		if err != nil {
			return
		}
		real = append(real, r)
	}
	acks, err := windivert.InboundTCPAck(c.addr.AddrPort(), port, packets[0].seq())
	if err != nil {
		return
	}
	h, err := openDivert(filter.Longer(last.seq(), n).Or(acks))
	if err != nil {
		errors.LogDebug(c.ctx, "Decoy222: the resend of the first part is left to Windows, WinDivert: ", err)
		return
	}
	rtt := time.Duration(before.RttUs) * time.Microsecond
	again := max(2*rtt, 100*time.Millisecond)
	var cut atomic.Pointer[divertPacket]
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, windivert.MTUMax)
		var sent time.Time
		for {
			p := &divertPacket{}
			size, err := h.Recv(buf, &p.addr)
			if err != nil {
				return
			}
			p.data = buf[:size]
			var ok bool
			p.ip, p.tcp, ok = packetHeaders(p.data)
			if ok && p.isSACK() {
				// every packet of the rest brings one, a later one means the resend got lost
				if time.Since(sent) > rtt {
					sent = time.Now()
					c.resent.Store(true)
					for _, r := range real {
						_ = r.inject(h)
					}
				}
				continue
			}
			if ok && len(p.data) > p.ip+p.tcp+n {
				if after, err := p.fake(p.data[p.ip+p.tcp+n:], uint32(n), decoyDrop{}); err == nil {
					cut.Store(after)
					p = real[len(real)-1]
				}
			}
			_ = p.inject(h)
		}
	}()
	go func() {
		defer h.Close()
		// nothing past the first part is sent yet
		end := before.BytesOut - uint64(before.BytesRetrans)
		decoyed := time.Now()
		for deadline := decoyed.Add(decoyAckWait); time.Now().Before(deadline); time.Sleep(resendPoll) {
			info := connInfo(c.raw)
			if info == nil || info.State != tcpEstablished {
				break
			}
			acked := info.acked()
			if acked >= end {
				if p := cut.Load(); p != nil && acked == end {
					_ = p.inject(h)
				}
				break
			}
			// without a rest there is no SACK to wait for
			if acked+uint64(info.InFlight) > end && c.silent(info) && time.Since(decoyed) > again {
				decoyed = time.Now()
				errors.LogInfo(c.ctx, "Decoy222: no answer from ", c.addr, ", the decoy is sent again")
				for _, f := range fakes {
					_ = f.inject(h)
				}
			}
		}
		_ = h.ShutdownRecv()
		<-done
	}()
}
