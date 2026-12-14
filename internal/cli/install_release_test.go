package cli

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"hardenora/internal/release"
)

func TestSemverScriptAgreesWithReleaseCompare(t *testing.T) {
	script := filepath.Join(repoRoot(t), "scripts", "semver.sh")
	pairs := [][2]string{
		{"0.5.0-alpha", "0.5.1-alpha"},
		{"0.5.0-alpha", "0.5.0-beta"},
		{"0.9.0-rc.1", "0.9.0-rc.2"},
		{"0.9.0-rc.1", "0.9.0"},
		{"1.0.0", "1.0.0"},
		{"1.0.1", "1.0.0"},
	}
	for _, pair := range pairs {
		out, err := exec.Command("sh", script, "compare", pair[0], pair[1]).Output()
		if err != nil {
			t.Fatalf("%v %s", err, out)
		}
		want, err := release.Compare(pair[0], pair[1])
		if err != nil {
			t.Fatal(err)
		}
		got, err := strconv.Atoi(strings.TrimSpace(string(out)))
		if err != nil || got != want {
			t.Fatalf("%s ? %s script %q go %d", pair[0], pair[1], out, want)
		}
	}
}

func TestInstallerRefusesReleaseWithoutTrustKey(t *testing.T) {
	dir := t.TempDir()
	// Use an isolated copy without a trust root, even after the repository
	// receives its official release public key.
	script := filepath.Join(dir, "install.sh")
	if err := os.WriteFile(script, mustRead(t, filepath.Join(repoRoot(t), "scripts", "install.sh")), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", script)
	cmd.Env = append(os.Environ(), "HOME="+dir, "DEST="+filepath.Join(dir, "hardenora"))
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "No trusted release public key is configured") {
		t.Fatalf("err %v output %s", err, out)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "hardenora")); !os.IsNotExist(statErr) {
		t.Fatal("installer wrote a binary without a trust key")
	}
}

func TestOfflineInstallVerifiesSignature(t *testing.T) {
	layout := signedBundle(t, elfHeader(nativeMachine()), "0.5.0-alpha")
	dest := filepath.Join(layout.home, "installed")
	cmd := exec.Command("sh", filepath.Join(layout.scripts, "install.sh"), "--offline", "--bundle", layout.bundle)
	cmd.Env = []string{"HOME=" + layout.home, "DEST=" + dest, "PATH=" + os.Getenv("PATH")}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	body, err := os.ReadFile(dest)
	if err != nil || body[0] != 0x7f {
		t.Fatalf("installed %v %v", body, err)
	}

	kept := dest + ".kept"
	if err := os.WriteFile(kept, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	bad := layout.bundle + ".bad"
	if err := os.WriteFile(bad, []byte("not a release"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The checksum file still names the original archive, so a renamed corrupt
	// file is rejected and the previous binary stays.
	cmd = exec.Command("sh", filepath.Join(layout.scripts, "install.sh"), "--offline", "--bundle", layout.bundle)
	flip(t, layout.sig)
	cmd.Env = []string{"HOME=" + layout.home, "DEST=" + kept, "PATH=" + os.Getenv("PATH")}
	if _, err := cmd.CombinedOutput(); err == nil {
		t.Fatal("bad signature was accepted")
	}
	body, err = os.ReadFile(kept)
	if err != nil || string(body) != "old" {
		t.Fatal("previous binary was replaced after a bad signature")
	}
}

func TestOfflineInstallRejectsWrongArchitectureAndDowngrade(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatal(err)
	}
	layout := signedBundle(t, elfHeader(foreignMachine()), "0.5.0-alpha")
	dest := filepath.Join(layout.home, "installed")
	if err := os.WriteFile(dest, []byte("stay"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", filepath.Join(layout.scripts, "install.sh"), "--offline", "--bundle", layout.bundle)
	cmd.Env = []string{"HOME=" + layout.home, "DEST=" + dest, "PATH=" + os.Getenv("PATH")}
	if _, err := cmd.CombinedOutput(); err == nil {
		t.Fatal("arm64 ELF was installed on this machine")
	}
	body, err := os.ReadFile(dest)
	if err != nil || string(body) != "stay" {
		t.Fatal("existing file changed")
	}

	good := signedBundle(t, elfHeader(nativeMachine()), "0.5.0-alpha")
	current := filepath.Join(good.home, "current")
	script := "#!/bin/sh\nprintf '%s\\n' 'hardenora 9.0.0'\n"
	if err := os.WriteFile(current, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command("sh", filepath.Join(good.scripts, "install.sh"), "--offline", "--bundle", good.bundle)
	cmd.Env = []string{"HOME=" + good.home, "DEST=" + current, "PATH=" + os.Getenv("PATH")}
	if _, err := cmd.CombinedOutput(); err == nil {
		t.Fatal("downgrade was accepted")
	}
	body, err = os.ReadFile(current)
	if err != nil || !strings.Contains(string(body), "hardenora 9.0.0") {
		t.Fatal("downgrade replaced the newer binary")
	}
}

func TestPurgeKeepsBinaryDuringRecovery(t *testing.T) {
	home := t.TempDir()
	dest := filepath.Join(home, "hardenora")
	if err := os.WriteFile(dest, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	txn := filepath.Join(home, ".local", "state", "hardenora", "transactions", "0123456789abcdef")
	if err := os.MkdirAll(txn, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(txn, "transaction.json"), []byte("{\"status\": \"recovery_required\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", filepath.Join(repoRoot(t), "scripts", "uninstall.sh"))
	cmd.Env = append(os.Environ(), "HOME="+home, "DEST="+dest, "HARDENORA_PURGE=yes")
	if _, err := cmd.CombinedOutput(); err == nil {
		t.Fatal("purge succeeded during recovery")
	}
	if _, err := os.Stat(dest); err != nil {
		t.Fatal("binary was removed during a refused purge")
	}
	if _, err := os.Stat(filepath.Join(txn, "transaction.json")); err != nil {
		t.Fatal("recovery journal was removed")
	}
}

type bundleLayout struct {
	home, scripts, bundle, sig string
}

func signedBundle(t *testing.T, binary []byte, version string) bundleLayout {
	t.Helper()
	root := t.TempDir()
	scripts := filepath.Join(root, "scripts")
	trust := filepath.Join(scripts, "trust")
	if err := os.MkdirAll(trust, 0o755); err != nil {
		t.Fatal(err)
	}
	repo := repoRoot(t)
	for _, name := range []string{"install.sh", "semver.sh", "verify-release.sh"} {
		body, err := os.ReadFile(filepath.Join(repo, "scripts", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(scripts, name), body, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(root, "private.pem")
	pub := filepath.Join(trust, "release-public-key.pem")
	run(t, "openssl", "genpkey", "-algorithm", "ED25519", "-out", key)
	run(t, "openssl", "pkey", "-in", key, "-pubout", "-out", pub)
	releaseDir := filepath.Join(root, "release")
	if err := os.MkdirAll(releaseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(releaseDir, "hardenora-linux-amd64.tar.gz")
	writeTar(t, archive, map[string][]byte{
		"hardenora": binary,
		"VERSION":   []byte(version + "\n"),
	})
	sum := sha256.Sum256(mustRead(t, archive))
	sums := filepath.Join(releaseDir, "SHA256SUMS")
	line := hex.EncodeToString(sum[:]) + "  hardenora-linux-amd64.tar.gz\n"
	if err := os.WriteFile(sums, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	run(t, "openssl", "pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", sums, "-out", sums+".sig")
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	return bundleLayout{home: home, scripts: scripts, bundle: archive, sig: sums + ".sig"}
}

func nativeMachine() byte {
	if runtime.GOARCH == "arm64" {
		return 0xb7
	}
	return 0x3e
}

func foreignMachine() byte {
	if runtime.GOARCH == "arm64" {
		return 0x3e
	}
	return 0xb7
}

func elfHeader(machine byte) []byte {
	buf := make([]byte, 64)
	copy(buf, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	buf[18] = machine
	return buf
}

func writeTar(t *testing.T, path string, files map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		hdr := &tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
}

func flip(t *testing.T, path string) {
	t.Helper()
	body := mustRead(t, path)
	body[0] ^= 0xff
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %s", name, err, out)
	}
}
