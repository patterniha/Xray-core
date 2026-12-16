//go:build darwin

package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var target = flag.String("ip", "1.1.1.1", "HTTP server that answers 301 with the request path")

func request(tag string) []byte {
	return []byte("GET /" + tag + " HTTP/1.1\r\nHost: " + *target + "\r\nConnection: close\r\n\r\n")
}

func run(name string, ttl int, wait time.Duration, zeroCopy bool) {
	decoy, real := request("DECOY-0000"), request("REAL--0000")
	conn, err := net.DialTimeout("tcp4", *target+":80", 5*time.Second)
	if err != nil {
		fmt.Printf("[%s] dial error: %v\n", name, err)
		return
	}
	defer conn.Close()
	raw, _ := conn.(*net.TCPConn).SyscallConn()
	var fd int
	_ = raw.Control(func(f uintptr) { fd = int(f) })
	def, _ := unix.GetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL)
	f, err := os.CreateTemp("", "d222-")
	if err != nil {
		fmt.Printf("[%s] temp file: %v\n", name, err)
		return
	}
	defer os.Remove(f.Name())
	defer f.Close()
	_, _ = f.Write(decoy)
	mem, err := unix.Mmap(int(f.Fd()), 0, len(decoy), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		fmt.Printf("[%s] mmap: %v\n", name, err)
		return
	}
	defer unix.Munmap(mem)
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, ttl)
	if zeroCopy {
		var off int64
		var n int
		var serr error
		_ = raw.Write(func(s uintptr) bool {
			n, serr = unix.Sendfile(int(s), int(f.Fd()), &off, len(decoy))
			return serr != unix.EAGAIN
		})
		if serr != nil {
			fmt.Printf("[%s] sendfile: %d bytes, %v\n", name, n, serr)
			return
		}
	} else if _, err := conn.Write(decoy); err != nil {
		fmt.Printf("[%s] write: %v\n", name, err)
		return
	}
	time.Sleep(wait)
	copy(mem, real)
	_ = unix.Msync(mem, unix.MS_SYNC)
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, def)
	start := time.Now()
	_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	answer, _ := io.ReadAll(conn)
	got := "nothing"
	switch {
	case strings.Contains(string(answer), "REAL--0000"):
		got = "the REAL bytes: the swap works"
	case strings.Contains(string(answer), "DECOY-0000"):
		got = "the DECOY bytes: the kernel resent its own copy"
	}
	fmt.Printf("[%s ttl=%d wait=%v] server answered after %d ms to %s\n", name, ttl, wait, time.Since(start).Milliseconds(), got)
}

func main() {
	flag.Parse()
	fmt.Println("control: a normal TTL, no swap expected to matter")
	run("write ", 64, 0, false)
	for _, wait := range []time.Duration{0, 20 * time.Millisecond, 100 * time.Millisecond} {
		run("write   ", 2, wait, false)
		run("sendfile", 2, wait, true)
	}
}
