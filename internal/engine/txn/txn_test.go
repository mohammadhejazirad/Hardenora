package txn

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenMarksInterruptedAsRecovery(t *testing.T) {
	dir := t.TempDir()
	store := Store{Dir: dir}
	rec := Record{ID: "abc", Status: Applying, PlanID: "p", ManagedPath: "/etc/sysctl.d/99-hardenora.conf"}
	if err := store.Save(rec); err != nil {
		t.Fatal(err)
	}
	if err := store.Open(); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load("abc")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != RecoveryRequired {
		t.Fatalf("status %s", got.Status)
	}
	info, err := os.Stat(filepath.Join(dir, "transactions", "abc", "transaction.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
}
