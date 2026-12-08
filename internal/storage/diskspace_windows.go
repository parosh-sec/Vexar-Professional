package storage

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

func availableDiskBytes(dir string) (uint64, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return 0, err
	}
	path, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return 0, err
	}
	var available uint64
	err = windows.GetDiskFreeSpaceEx(path, &available, nil, nil)
	return available, err
}
