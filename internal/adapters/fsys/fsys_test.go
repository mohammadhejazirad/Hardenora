package fsys

import (
	"os"
	"path/filepath"
	"testing"

	"hardenora/internal/security"
)

func TestAtomicWriteRefusesSymlink(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	if err := os.WriteFile(outside, []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "etc/target")); err != nil {
		t.Fatal(err)
	}
	fs := RootFS{Root: root}
	if err := fs.AtomicWrite("/etc/target", []byte("changed\n"), 0o644); err != security.ErrSymlink {
		t.Fatalf("err %v", err)
	}
	b, err := os.ReadFile(outside)
	if err != nil || string(b) != "keep\n" {
		t.Fatalf("outside changed: %s %v", b, err)
	}
}

func TestReadRejectsRelativePath(t *testing.T) {
	fs := RootFS{Root: t.TempDir()}
	if _, err := fs.ReadFile("etc/passwd"); err == nil {
		t.Fatal("relative path accepted")
	}
}
