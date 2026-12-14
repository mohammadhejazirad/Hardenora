package txn

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenMarksInterruptedAsRecovery(t *testing.T) {
	dir := t.TempDir()
	store := Store{Dir: dir}
	rec := Record{ID: "0123456789abcdef", Status: Applying, PlanID: "p", ManagedPath: "/etc/sysctl.d/99-hardenora.conf"}
	if err := store.Save(rec); err != nil {
		t.Fatal(err)
	}
	unlock, err := store.Lock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := store.Open(); err != nil {
		t.Fatal(err)
	}
	if err := store.Reconcile(); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load("0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != RecoveryRequired {
		t.Fatalf("status %s", got.Status)
	}
	info, err := os.Stat(filepath.Join(dir, "transactions", "0123456789abcdef", "transaction.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
}

func TestRejectsTraversalID(t *testing.T) {
	store := Store{Dir: t.TempDir()}
	if _, err := store.Load("../etc/passwd"); err == nil {
		t.Fatal("accepted a path as a transaction id")
	}
	if err := store.Save(Record{ID: "abc", Status: Planned}); err == nil {
		t.Fatal("accepted a short id")
	}
}
