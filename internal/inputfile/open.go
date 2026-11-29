// Package inputfile opens regular files explicitly selected by the caller.
package inputfile

import (
	"errors"
	"os"
	"path/filepath"
)

// ErrNotRegular indicates that the selected path does not identify a regular file.
var ErrNotRegular = errors.New("input must be a regular file")

// Open resolves the selected path, including symlinks, checks the opened
// file's type and compares its identity with the resolved path's metadata.
// The caller must close the returned file.
func Open(path string) (*os.File, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, ErrNotRegular
	}

	info, err := os.Lstat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return nil, ErrNotRegular
	}

	return openRegular(os.OpenFile, resolved, info)
}

// OpenInRoot opens name within root and requires the opened file to match
// the regular file previously selected by the caller with root.Lstat.
// The caller must close the returned file.
func OpenInRoot(root *os.Root, name string, expected os.FileInfo) (*os.File, error) {
	return openRegular(root.OpenFile, name, expected)
}

func openRegular(open func(string, int, os.FileMode) (*os.File, error), name string, expected os.FileInfo) (*os.File, error) {
	f, err := open(name, readFlags, 0)
	if err != nil {
		return nil, err
	}

	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() {
		_ = f.Close()
		return nil, ErrNotRegular
	}

	if !os.SameFile(expected, opened) {
		_ = f.Close()
		return nil, errors.New("input changed while opening")
	}

	return f, nil
}
