package inputfile_test

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/skarm/deslop-please/internal/inputfile"
)

func TestOpen(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	path := filepath.Join(root, "config.json")
	const content = `{"schemaVersion":1}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	want, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name, path string
		link       bool
	}{
		{name: "regular_file", path: path},
		{name: "symlink_to_regular_file", path: filepath.Join(root, "alias.json"), link: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if test.link {
				makeSymlink(t, filepath.Base(path), test.path)
			}
			f, err := inputfile.Open(test.path)
			if err != nil {
				t.Fatalf("open selected file: %v", err)
			}
			t.Cleanup(func() {
				if err := f.Close(); err != nil {
					t.Errorf("close selected file: %v", err)
				}
			})
			got, err := f.Stat()
			if err != nil || !os.SameFile(want, got) {
				t.Fatalf("opened file is not the selected file: %v, %v", got, err)
			}
			data, err := io.ReadAll(f)
			if err != nil || string(data) != content {
				t.Fatalf("read selected file: got %q, %v, want %q", data, err, content)
			}
		})
	}
}

func TestOpenRejectsNonRegularPaths(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, path, linkTarget string
	}{
		{name: "directory", path: "."},
		{name: "missing_file", path: "missing.json"},
		{name: "symlink_to_directory", path: "alias", linkTarget: "."},
		{name: "dangling_symlink", path: "alias.json", linkTarget: "missing-target.json"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			path := filepath.Join(root, test.path)
			if test.linkTarget != "" {
				makeSymlink(t, test.linkTarget, path)
			}
			f, err := inputfile.Open(path)
			if f != nil {
				_ = f.Close()
				t.Error("returned an open file for a non-regular path")
			}
			if !errors.Is(err, inputfile.ErrNotRegular) {
				t.Errorf("Open returned %v, want ErrNotRegular", err)
			}
		})
	}
}

func TestOpenInRootChecksFileIdentity(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for _, name := range []string{"selected", "different"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("contents"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Errorf("close root: %v", err)
		}
	})

	selected, err := root.Lstat("selected")
	if err != nil {
		t.Fatal(err)
	}
	f, err := inputfile.OpenInRoot(root, "selected", selected)
	if err != nil {
		t.Fatalf("open selected file: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	f, err = inputfile.OpenInRoot(root, "different", selected)
	if f != nil {
		_ = f.Close()
		t.Error("opened a different regular file")
	}
	if err == nil {
		t.Error("different file did not produce an error")
	}
}

func makeSymlink(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		const privilegeNotHeld = syscall.Errno(1314) // Windows ERROR_PRIVILEGE_NOT_HELD.
		if runtime.GOOS == "windows" && (errors.Is(err, os.ErrPermission) || errors.Is(err, privilegeNotHeld)) {
			t.Skipf("Windows symlink creation is unavailable: %v", err)
		}
		t.Fatalf("create fixture symlink to %q: %v", target, err)
	}
}
