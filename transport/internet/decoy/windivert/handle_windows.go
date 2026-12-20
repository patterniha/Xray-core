//go:build windows

package windivert

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// IOCTL codes from windivert_device.h: CTL_CODE(FILE_DEVICE_NETWORK, function, method, access).
var (
	ioctlInitialize = ctlCode(0x921, methodOutDirect, accessReadWrite)
	ioctlStartup    = ctlCode(0x922, methodInDirect, accessReadWrite)
	ioctlRecv       = ctlCode(0x923, methodOutDirect, accessRead)
	ioctlSend       = ctlCode(0x924, methodInDirect, accessReadWrite)
	ioctlShutdown   = ctlCode(0x927, methodInDirect, accessReadWrite)
)

const (
	fileDeviceNetwork = 0x12
	methodInDirect    = 1
	methodOutDirect   = 2
	accessRead        = 1
	accessReadWrite   = 3

	// WINDIVERT_IOCTL and WINDIVERT_VERSION
	ioctlSize   = 16
	versionSize = 64

	magicDLL        = 0x4c4c447669645724
	magicSYS        = 0x5359537669645723
	versionMajor    = 2
	versionMinor    = 2
	priorityHighest = 30000
	shutdownRecv    = 1
)

func ctlCode(function, method, access uint32) uint32 {
	return fileDeviceNetwork<<16 | access<<14 | function<<2 | method
}

var deviceName, _ = windows.UTF16PtrFromString(`\\.\WinDivert`)

// Handle is a WinDivert handle at the network layer. Recv, Send and ShutdownRecv may run
// at the same time.
type Handle struct {
	device windows.Handle
	once   sync.Once
}

// Open opens a handle with priority 0 that diverts the packets f matches, and installs the
// driver when it is not loaded, as WinDivertOpen does.
func Open(f *Filter) (*Handle, error) {
	code, flags, err := f.encode()
	if err != nil {
		return nil, err
	}
	device, err := windows.CreateFile(deviceName, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OVERLAPPED, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		if err = installDriver(); err != nil {
			return nil, err
		}
		device, err = windows.CreateFile(deviceName, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OVERLAPPED, 0)
	}
	if err != nil {
		return nil, fmt.Errorf("windivert: open the device: %w", err)
	}
	h := &Handle{device: device}
	if err := h.initialize(); err != nil {
		h.Close()
		return nil, err
	}
	req := new(request)
	binary.LittleEndian.PutUint64(req.in[0:], flags)
	if _, err := h.do(ioctlStartup, req, code); err != nil {
		h.Close()
		return nil, fmt.Errorf("windivert: start the filter: %w", err)
	}
	return h, nil
}

func (h *Handle) initialize() error {
	req := new(request)
	// layer 0 (network), the priority moved to non-negative, no flags
	binary.LittleEndian.PutUint32(req.in[4:], priorityHighest)
	version := make([]byte, versionSize)
	binary.LittleEndian.PutUint64(version[0:], magicDLL)
	binary.LittleEndian.PutUint32(version[8:], versionMajor)
	binary.LittleEndian.PutUint32(version[12:], versionMinor)
	binary.LittleEndian.PutUint32(version[16:], uint32(unsafe.Sizeof(uintptr(0))*8))
	if _, err := h.do(ioctlInitialize, req, version); err != nil {
		return fmt.Errorf("windivert: initialize: %w", err)
	}
	if binary.LittleEndian.Uint64(version[0:]) != magicSYS || binary.LittleEndian.Uint32(version[8:]) < versionMajor {
		// what WinDivertOpen sets for a driver it can't talk to
		return fmt.Errorf("windivert: driver version %d.%d: %w", binary.LittleEndian.Uint32(version[8:]), binary.LittleEndian.Uint32(version[12:]), windows.ERROR_DRIVER_FAILED_PRIOR_UNLOAD)
	}
	return nil
}

// Recv takes the next packet the filter matched; after ShutdownRecv it fails with
// ERROR_NO_DATA once the queue is empty.
func (h *Handle) Recv(buf []byte, addr *Address) (int, error) {
	req := new(request)
	binary.LittleEndian.PutUint64(req.in[0:], uint64(uintptr(unsafe.Pointer(&req.addr))))
	n, err := h.do(ioctlRecv, req, buf)
	if err != nil {
		return 0, err
	}
	*addr = req.addr
	return int(n), nil
}

// Send injects a packet; addr is the one Recv gave, its checksum bits set by CalcChecksums
// for a packet changed or made.
func (h *Handle) Send(packet []byte, addr *Address) error {
	req := new(request)
	req.addr = *addr
	binary.LittleEndian.PutUint64(req.in[0:], uint64(uintptr(unsafe.Pointer(&req.addr))))
	binary.LittleEndian.PutUint64(req.in[8:], uint64(len(req.addr)))
	_, err := h.do(ioctlSend, req, packet)
	return err
}

// ShutdownRecv stops the queueing of new packets; those queued still come from Recv.
func (h *Handle) ShutdownRecv() error {
	req := new(request)
	binary.LittleEndian.PutUint32(req.in[0:], shutdownRecv)
	_, err := h.do(ioctlShutdown, req, nil)
	return err
}

// Close closes the handle: the packets still queued are dropped.
func (h *Handle) Close() error {
	var err error
	h.once.Do(func() { err = windows.CloseHandle(h.device) })
	return err
}

// request holds what the driver uses until an ioctl completes: the OVERLAPPED and the
// WINDIVERT_ADDRESS whose pointer the WINDIVERT_IOCTL carries.
type request struct {
	ov   windows.Overlapped
	in   [ioctlSize]byte
	addr Address
}

// do runs one ioctl and waits for it, with an event of its own so that ioctls may overlap.
// req and buf are pinned meanwhile: the driver writes to them after DeviceIoControl returns.
func (h *Handle) do(code uint32, req *request, buf []byte) (uint32, error) {
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(req)
	var out *byte
	if len(buf) > 0 {
		out = &buf[0]
		pinner.Pin(out)
	}
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(event)
	req.ov.HEvent = event
	var n uint32
	err = windows.DeviceIoControl(h.device, code, &req.in[0], ioctlSize, out, uint32(len(buf)), &n, &req.ov)
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		err = windows.GetOverlappedResult(h.device, &req.ov, &n, true)
	}
	return n, err
}
