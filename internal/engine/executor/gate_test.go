package executor

import (
	"context"
	"os"
	"testing"

	"hardenora/internal/action"
	"hardenora/internal/adapters/fsys"
	"hardenora/internal/engine/txn"
	"hardenora/internal/hostview"
	"hardenora/internal/inventory"
	"hardenora/internal/platform"
)

func TestExperimentalApplyRefusesLiveRootAndContainer(t *testing.T) {
	live := Request{
		Experimental: true,
		FS:           fsys.RootFS{Root: "/"},
		View: hostview.View{Snap: inventory.Snapshot{
			ApplyPolicy: platform.ApplyAuditOnly,
			Support:     platform.SupportExperimental,
		}},
	}
	if err := applyAllowed(live); err == nil {
		t.Fatal("experimental apply was allowed on the live root")
	}
	boxed := Request{
		Experimental: true,
		FS:           fsys.RootFS{Root: t.TempDir()},
		View: hostview.View{Snap: inventory.Snapshot{
			ApplyPolicy: platform.ApplyAuditOnly,
			Support:     platform.SupportExperimental,
			Container:   "docker",
		}},
	}
	if err := applyAllowed(boxed); err == nil {
		t.Fatal("kernel apply was allowed inside a container")
	}
	yesOnly := Request{
		FS: fsys.RootFS{Root: t.TempDir()},
		View: hostview.View{Snap: inventory.Snapshot{
			ApplyPolicy: platform.ApplyAuditOnly,
			Support:     platform.SupportExperimental,
		}},
	}
	if err := applyAllowed(yesOnly); err == nil {
		t.Fatal("--yes alone was treated as experimental permission")
	}
}

func TestRestoreRejectsMismatchedBackup(t *testing.T) {
	dir := t.TempDir()
	store := txn.Store{Dir: dir}
	const id = "0123456789abcdef"
	rec := txn.Record{
		ID: id, Status: txn.Committed, ManagedPath: action.ManagedSysctlPath,
		BeforeSHA256:  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Existed:       false,
		RuntimeBefore: map[string]string{"kernel.randomize_va_space": "0"},
	}
	if err := store.Save(rec); err != nil {
		t.Fatal(err)
	}
	backup, err := store.BackupFile(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir+"/transactions/"+id, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backup, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Restore(context.Background(), fsys.RootFS{Root: t.TempDir()}, store, rec)
	if err == nil || got.Status != txn.RecoveryRequired {
		t.Fatalf("status %s err %v", got.Status, err)
	}
}

func TestRestoreStopsWhenItsOwnContextIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	store := txn.Store{Dir: t.TempDir()}
	rec := txn.Record{ID: "0123456789abcdef", Status: txn.RollingBack, ManagedPath: action.ManagedSysctlPath}
	if err := store.Save(rec); err != nil {
		t.Fatal(err)
	}
	got, err := Restore(ctx, fsys.RootFS{Root: t.TempDir()}, store, rec)
	if err == nil || got.Status != txn.RecoveryRequired {
		t.Fatalf("status %s err %v", got.Status, err)
	}
}
