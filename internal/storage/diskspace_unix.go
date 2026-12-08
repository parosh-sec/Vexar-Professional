//go:build linux || darwin

package storage

import "syscall"

func availableDiskBytes(dir string) (uint64, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return 0, err
	}
	if fs.Bsize <= 0 {
		return 0, syscall.EINVAL
	}
	return uint64(fs.Bavail) * uint64(fs.Bsize), nil
}
