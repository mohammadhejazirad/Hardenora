package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProfileFilesParse(t *testing.T) {
	dir := filepath.Join("..", "..", "policies", "profiles")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) < 4 {
		t.Fatalf("profiles: %d", len(entries))
	}
	for _, e := range entries {
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := Parse(f, nil)
		f.Close()
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		if doc.Profile == "" {
			t.Fatalf("%s has no profile", e.Name())
		}
	}
}
