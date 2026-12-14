package policy

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"hardenora/internal/security"
)

// VerifyResult reports checksum coverage. SignatureChecked is false when no key was supplied.
type VerifyResult struct {
	Files            int
	SignatureChecked bool
}

// VerifyBundle checks a SHA256 manifest. Paths are relative to dir.
// A signature file is trusted only when pub is a 32-byte Ed25519 key.
// The manifest is data, never an executable payload.
func VerifyBundle(manifestPath string, pub ed25519.PublicKey) (VerifyResult, error) {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return VerifyResult{}, err
	}
	if len(raw) > MaxBytes {
		return VerifyResult{}, errors.New("manifest exceeds size limit")
	}
	dir := filepath.Dir(manifestPath)
	var res VerifyResult
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		sum, rel, ok := strings.Cut(line, "  ")
		if !ok || len(sum) != 64 {
			return VerifyResult{}, fmt.Errorf("invalid manifest line")
		}
		if _, err := hex.DecodeString(sum); err != nil {
			return VerifyResult{}, fmt.Errorf("invalid checksum")
		}
		clean, err := cleanRel(rel)
		if err != nil {
			return VerifyResult{}, err
		}
		full := filepath.Join(dir, filepath.FromSlash(clean))
		got, err := hashFile(full)
		if err != nil {
			return VerifyResult{}, fmt.Errorf("%s: %w", clean, err)
		}
		if got != sum {
			return VerifyResult{}, fmt.Errorf("%s checksum does not match", clean)
		}
		res.Files++
	}
	if err := sc.Err(); err != nil {
		return VerifyResult{}, err
	}
	if res.Files == 0 {
		return VerifyResult{}, errors.New("manifest lists no files")
	}
	if len(pub) == 0 {
		return res, nil
	}
	if len(pub) != ed25519.PublicKeySize {
		return VerifyResult{}, errors.New("public key must be 32 bytes")
	}
	sig, err := os.ReadFile(manifestPath + ".sig")
	if err != nil {
		return VerifyResult{}, errors.New("signature file is missing")
	}
	sig, err = hex.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return VerifyResult{}, errors.New("signature is not a hex Ed25519 signature")
	}
	if !ed25519.Verify(pub, raw, sig) {
		return VerifyResult{}, errors.New("signature does not match the manifest")
	}
	res.SignatureChecked = true
	return res, nil
}

func cleanRel(rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	if rel == "" || strings.ContainsRune(rel, 0) || strings.HasPrefix(rel, "/") || strings.Contains(rel, `\`) || strings.Contains(rel, "..") {
		return "", errors.New("manifest path must be relative")
	}
	logical := "/" + rel
	clean, err := security.CleanLogical(logical)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(clean, "/") {
		return "", errors.New("manifest path is not relative")
	}
	return strings.TrimPrefix(clean, "/"), nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 32<<20)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
