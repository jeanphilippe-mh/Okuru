//go:build !windows

package utils

import (
	"os"
	"path/filepath"
)

// OpenStorageArchive opens a published archive in the verified storage root.
func OpenStorageArchive(directory, name string) (*os.File, error) {
	root, err := openRuntimeArchiveRoot(directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return openStorageFileAt(root, nil, name)
}

func openStorageFileAt(root *os.Root, _ *StoragePathGuard, name string) (*os.File, error) {
	if root == nil || name == "." || !filepath.IsLocal(name) || filepath.Base(name) != name {
		return nil, os.ErrInvalid
	}
	return openRegularStorageLeaf(root, name)
}
