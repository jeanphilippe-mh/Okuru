//go:build darwin || linux

package utils

import (
	"os"

	"golang.org/x/sys/unix"
)

func openRegularStorageLeaf(root *os.Root, name string) (*os.File, error) {
	directory, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	// Open only the validated leaf. Nonblocking I/O lets us reject a FIFO
	// without waiting for a writer if the entry has changed.
	var descriptor int
	for {
		descriptor, err = unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	file := os.NewFile(uintptr(descriptor), name)
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, ErrStorageCapacity
	}
	return file, nil
}
