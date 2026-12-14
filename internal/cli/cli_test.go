package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hardenora/internal/app"
	"hardenora/internal/security"
)

func TestVersionJSONAndHelp(t *testing.T) {
	var out, errb bytes.Buffer
	code := Run([]string{"version", "--format", "json"}, strings.NewReader(""), &out, &errb, Options{Service: app.Service{}})
	if code != 0 {
		t.Fatalf("code %d %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "\"version\"") || security.ContainsArabicScript(out.String()) {
		t.Fatalf("version output: %s", out.String())
	}
	out.Reset()
	code = Run(nil, strings.NewReader(""), &out, &errb, Options{Service: app.Service{}})
	if code != 0 || !strings.Contains(out.String(), "hardenora") {
		t.Fatalf("help code %d %s", code, out.String())
	}
}

func TestPolicyVerifyChecksum(t *testing.T) {
	dir := t.TempDir()
	body := []byte("profile: balanced\n")
	if err := os.WriteFile(filepath.Join(dir, "balanced.yaml"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	manifest := filepath.Join(dir, "SHA256SUMS")
	line := hex.EncodeToString(sum[:]) + "  balanced.yaml\n"
	if err := os.WriteFile(manifest, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	code := Run([]string{"policy", "verify", manifest}, strings.NewReader(""), &out, &errb, Options{Service: app.Service{}})
	if code != 0 || !strings.Contains(out.String(), "signature was not checked") {
		t.Fatalf("code %d out %s err %s", code, out.String(), errb.String())
	}
}

func TestRulesListEnglish(t *testing.T) {
	var out bytes.Buffer
	code := Run([]string{"rules", "list"}, strings.NewReader(""), &out, &bytes.Buffer{}, Options{Service: app.Service{}})
	if code != 0 || !strings.Contains(out.String(), "SSH-001") {
		t.Fatalf("rules: %d %s", code, out.String())
	}
	if security.ContainsArabicScript(out.String()) {
		t.Fatal("arabic text in CLI output")
	}
}
