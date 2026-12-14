package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestInstallCopiesAndDoesNotRun(t *testing.T) {
	root := repoRoot(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "hardenora")
	if err := os.WriteFile(src, []byte{0x7f, 'E', 'L', 'F', 1}, 0o755); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "installed")
	cmd := exec.Command("sh", filepath.Join(root, "scripts/install.sh"), src)
	cmd.Env = append(os.Environ(), "DEST="+dest)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	body, err := os.ReadFile(dest)
	if err != nil || len(body) != 5 || body[0] != 0x7f {
		t.Fatalf("installed %q %v", body, err)
	}
}

func TestUninstallKeepsAForeignFile(t *testing.T) {
	root := repoRoot(t)
	dir := t.TempDir()
	dest := filepath.Join(dir, "hardenora")
	if err := os.WriteFile(dest, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(dir, "99-hardenora.conf")
	if err := os.WriteFile(keep, []byte("stay\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", filepath.Join(root, "scripts/uninstall.sh"))
	cmd.Env = append(os.Environ(), "DEST="+dest, "HOME="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("binary remained")
	}
	body, err := os.ReadFile(keep)
	if err != nil || string(body) != "stay\n" {
		t.Fatal("unrelated file changed")
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}
