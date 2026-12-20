//go:build !windows

package utils

import (
	"os"
	"path/filepath"
)

func OpenStorageArchive(path string) (*os.File, error) { return os.Open(path) }

// Check that we opened the same regular leaf we inspected, using the retained
// staging directory for both operations.
func openStagedUploadPart(root *os.Root, _ *StoragePathGuard, name string) (*os.File, error) {
	if root == nil || name == "." || !filepath.IsLocal(name) || filepath.Base(name) != name {
		return nil, os.ErrInvalid
	}
	before, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, ErrStorageCapacity
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	after, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		_ = file.Close()
		return nil, ErrStorageCapacity
	}
	return file, nil
}
