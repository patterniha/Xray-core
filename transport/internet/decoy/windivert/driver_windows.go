//go:build windows

package windivert

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
)

const driverServiceName = "WinDivert"

type assetFile struct {
	name string
	data []byte
}

// installDriver loads the driver as WinDivert.dll does when the device is missing: it starts
// the WinDivert service, made for the embedded driver unless another program left one.
func installDriver() error {
	if runtime.GOARCH == "386" {
		var wow64 bool
		if windows.IsWow64Process(windows.CurrentProcess(), &wow64) == nil && wow64 {
			return errors.New("windivert: a 32-bit xray can't load the driver on 64-bit Windows")
		}
	}
	asset, ok := driverAsset()
	if !ok {
		return fmt.Errorf("windivert: no driver for %s", runtime.GOARCH)
	}
	// the DLL's mutex: one install at a time, also with other WinDivert programs
	name, _ := windows.UTF16PtrFromString("WinDivertDriverInstallMutex")
	mutex, err := windows.CreateMutex(nil, false, name)
	if mutex == 0 {
		return fmt.Errorf("windivert: install mutex: %w", err)
	}
	defer windows.CloseHandle(mutex)
	if event, err := windows.WaitForSingleObject(mutex, windows.INFINITE); err != nil || event != windows.WAIT_OBJECT_0 && event != windows.WAIT_ABANDONED {
		return fmt.Errorf("windivert: install mutex: %v", err)
	}
	defer windows.ReleaseMutex(mutex)
	file, err := driverFile(asset)
	if err != nil {
		return err
	}
	// open until the driver is loaded: meanwhile no one can change the file or rename a
	// folder on its path
	defer file.Close()
	path, err := finalPath(file)
	if err != nil {
		return err
	}
	return startService(path)
}

// driverFile returns the driver file in the user cache directory, opened so that no one can
// write or delete it, with the embedded bytes: it is written again when they differ.
func driverFile(asset assetFile) (*os.File, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return nil, fmt.Errorf("windivert: %w", err)
	}
	dir := filepath.Join(base, "xray-core", "windivert", "v"+AssetVersion)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("windivert: %w", err)
	}
	path := filepath.Join(dir, asset.name)
	for range 2 {
		if f, err := openLocked(path); err == nil {
			if have, err := io.ReadAll(f); err == nil && bytes.Equal(have, asset.data) {
				return f, nil
			}
			f.Close()
		} else if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil, fmt.Errorf("windivert: %w", err)
		}
		tmp := path + ".tmp-" + strconv.Itoa(os.Getpid())
		if err := os.WriteFile(tmp, asset.data, 0o644); err != nil {
			return nil, fmt.Errorf("windivert: %w", err)
		}
		if err := os.Rename(tmp, path); err != nil {
			os.Remove(tmp)
			return nil, fmt.Errorf("windivert: %w", err)
		}
	}
	return nil, errors.New("windivert: the driver file was changed while it was written")
}

func openLocked(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// finalPath is where f really is, with no link on the way, so the driver loaded is the file
// checked.
func finalPath(f *os.File) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(f.Fd()), &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", fmt.Errorf("windivert: %w", err)
	}
	if n >= uint32(len(buf)) {
		return "", errors.New("windivert: the driver path is too long")
	}
	path := windows.UTF16ToString(buf[:n])
	// \\?\C:\... as C:\..., the form the DLL gives the service manager
	if strings.HasPrefix(path, `\\?\`) && len(path) > 6 && path[5] == ':' {
		path = path[4:]
	}
	return path, nil
}

func startService(path string) error {
	serviceName, _ := windows.UTF16PtrFromString(driverServiceName)
	pathName, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("windivert: %w", err)
	}
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ALL_ACCESS)
	if err != nil {
		return fmt.Errorf("windivert: open the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(manager)
	// a service another program made is started as it is, as the DLL does
	service, err := windows.OpenService(manager, serviceName, windows.SERVICE_ALL_ACCESS)
	if err != nil {
		service, err = windows.CreateService(manager, serviceName, serviceName, windows.SERVICE_ALL_ACCESS,
			windows.SERVICE_KERNEL_DRIVER, windows.SERVICE_DEMAND_START, windows.SERVICE_ERROR_NORMAL, pathName, nil, nil, nil, nil, nil)
		if errors.Is(err, windows.ERROR_SERVICE_EXISTS) {
			service, err = windows.OpenService(manager, serviceName, windows.SERVICE_ALL_ACCESS)
		}
		if err != nil {
			return fmt.Errorf("windivert: create the driver service: %w", err)
		}
	}
	defer windows.CloseServiceHandle(service)
	switch err := windows.StartService(service, 0, nil); {
	case err == nil:
		// as the DLL does: the driver unloads once stopped with no handle open, or at reboot
		_ = windows.DeleteService(service)
	case errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING):
	default:
		return fmt.Errorf("windivert: start the driver: %w", err)
	}
	return nil
}
