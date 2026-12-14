package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestBundleChecksumAndSignature(t *testing.T) {
	dir := t.TempDir()
	body := []byte("schema_version: 1\nprofile: balanced\n")
	if err := os.WriteFile(filepath.Join(dir, "balanced.yaml"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	sum, err := hashFile(filepath.Join(dir, "balanced.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(dir, "SHA256SUMS")
	text := sum + "  balanced.yaml\n"
	if err := os.WriteFile(manifest, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := VerifyBundle(manifest, nil)
	if err != nil || res.Files != 1 || res.SignatureChecked {
		t.Fatalf("%+v %v", res, err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, []byte(text))
	if err := os.WriteFile(manifest+".sig", []byte(hex.EncodeToString(sig)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = VerifyBundle(manifest, pub)
	if err != nil || !res.SignatureChecked {
		t.Fatalf("signed: %+v %v", res, err)
	}
	if _, err := VerifyBundle(manifest, pub[:len(pub)-1]); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestBundleRejectsEscape(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(dir, "SHA256SUMS")
	if err := os.WriteFile(manifest, []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  ../secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundle(manifest, nil); err == nil {
		t.Fatal("path escape accepted")
	}
}
