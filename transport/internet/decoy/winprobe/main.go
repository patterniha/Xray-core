//go:build windows

package main

import (
	"bytes"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const sioTCPInfo = 0xD8000027

type tcpInfo struct {
	State, Mss                                              uint32
	ConnMs                                                  uint64
	Timestamps                                              bool
	RttUs, MinRttUs, InFlight, Cwnd, SndWnd, RcvWnd, RcvBuf uint32
	BytesOut, BytesIn                                       uint64
	Reordered, BytesRetrans, FastRetrans, DupAcks, Timeouts uint32
	SynRetrans                                              uint8
}

var target = flag.String("ip", "1.1.1.1", "HTTP server that answers 301 with the request path")

func request(tag string) []byte {
	return []byte("GET /" + tag + " HTTP/1.1\r\nHost: " + *target + "\r\nConnection: close\r\n\r\n")
}

var (
	decoyReq = request("DECOY-0000")
	realReq  = request("REAL--0000")
)

func setTTL(h windows.Handle, ttl int) error {
	return windows.SetsockoptInt(h, windows.IPPROTO_IP, windows.IP_TTL, ttl)
}

func info(h windows.Handle) (string, uint32) {
	var in uint32
	var out tcpInfo
	var n uint32
	err := windows.WSAIoctl(h, sioTCPInfo, (*byte)(unsafe.Pointer(&in)), 4, (*byte)(unsafe.Pointer(&out)), uint32(unsafe.Sizeof(out)), &n, nil, 0)
	if err != nil {
		return "tcpinfo error: " + err.Error(), 0
	}
	return fmt.Sprintf("rtt=%dus bytesOut=%d bytesRetrans=%d timeouts=%d inFlight=%d", out.RttUs, out.BytesOut, out.BytesRetrans, out.Timeouts, out.InFlight), out.BytesRetrans
}

func plain(h windows.Handle, c *net.TCPConn, ttl, def int) error {
	if err := setTTL(h, ttl); err != nil {
		return err
	}
	if _, err := c.Write(decoyReq); err != nil {
		return err
	}
	time.Sleep(50 * time.Millisecond)
	return setTTL(h, def)
}

func transmit(wait time.Duration) func(h windows.Handle, c *net.TCPConn, ttl, def int) error {
	return func(h windows.Handle, c *net.TCPConn, ttl, def int) error {
		path := filepath.Join(os.TempDir(), fmt.Sprintf("d222-%d", time.Now().UnixNano()))
		name, _ := windows.UTF16PtrFromString(path)
		fh, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.CREATE_ALWAYS, windows.FILE_ATTRIBUTE_TEMPORARY|windows.FILE_FLAG_DELETE_ON_CLOSE, 0)
		if err != nil {
			return fmt.Errorf("CreateFile: %w", err)
		}
		f := os.NewFile(uintptr(fh), path)
		defer f.Close()
		if _, err := f.Write(decoyReq); err != nil {
			return err
		}
		if _, err := f.Seek(0, 0); err != nil {
			return err
		}
		ev, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(ev)
		ov := &windows.Overlapped{HEvent: ev | 1}
		if err := setTTL(h, ttl); err != nil {
			return err
		}
		err = windows.TransmitFile(h, fh, uint32(len(decoyReq)), uint32(len(decoyReq)), ov, nil, windows.TF_USE_KERNEL_APC|windows.TF_WRITE_BEHIND)
		if err != nil && err != windows.ERROR_IO_PENDING {
			return fmt.Errorf("TransmitFile: %w", err)
		}
		pending := err == windows.ERROR_IO_PENDING
		time.Sleep(wait)
		if _, err := f.WriteAt(realReq, 0); err != nil {
			return err
		}
		if err := setTTL(h, def); err != nil {
			return err
		}
		start := time.Now()
		ws, _ := windows.WaitForSingleObject(ev, 10000)
		fmt.Printf("    TransmitFile pending=%v, completed after swap in %dms (wait status %d)\n", pending, time.Since(start).Milliseconds(), ws)
		runtime.KeepAlive(ov)
		return nil
	}
}

func run(name string, ttl int, send func(h windows.Handle, c *net.TCPConn, ttl, def int) error) (string, uint32) {
	conn, err := net.DialTimeout("tcp4", *target+":80", 5*time.Second)
	if err != nil {
		fmt.Printf("[%s ttl=%d] dial error: %v\n", name, ttl, err)
		return "", 0
	}
	defer conn.Close()
	c := conn.(*net.TCPConn)
	var h windows.Handle
	raw, _ := c.SyscallConn()
	raw.Control(func(fd uintptr) { h = windows.Handle(fd) })
	def, _ := windows.GetsockoptInt(h, windows.IPPROTO_IP, windows.IP_TTL)
	start := time.Now()
	if err := send(h, c, ttl, def); err != nil {
		fmt.Printf("[%s ttl=%d] send error: %v\n", name, ttl, err)
		return "", 0
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	took := time.Since(start).Milliseconds()
	got := "NONE"
	switch {
	case bytes.Contains(buf[:n], []byte("/DECOY-0000")):
		got = "DECOY"
	case bytes.Contains(buf[:n], []byte("/REAL--0000")):
		got = "REAL"
	}
	stats, resent := info(h)
	fmt.Printf("[%s ttl=%d] server saw %s after %dms (default ttl %d, read err %v) %s\n", name, ttl, got, took, def, err, stats)
	return got, resent
}

func main() {
	flag.Parse()
	fmt.Println("start: Windows decoy swap probe against", *target)
	run("baseline", 0, func(h windows.Handle, c *net.TCPConn, _, _ int) error {
		_, err := c.Write(realReq)
		return err
	})
	use := 0
	for _, ttl := range []int{1, 2, 3, 4} {
		got, resent := run("plain-low-ttl", ttl, plain)
		if got == "DECOY" && resent > 0 && use == 0 {
			use = ttl
		}
	}
	if use == 0 {
		fmt.Println("end: no ttl gave a dropped first send, swap cases skipped")
		return
	}
	fmt.Println("using ttl", use, "for the swap cases; expected result is REAL")
	for i := 0; i < 2; i++ {
		run("transmitfile-swap-now", use, transmit(0))
	}
	for i := 0; i < 2; i++ {
		run("transmitfile-swap-20ms", use, transmit(20*time.Millisecond))
	}
	fmt.Println("end")
}
