package executor_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"hardenora/internal/action"
	"hardenora/internal/adapters/fsys"
	"hardenora/internal/adapters/runner"
	"hardenora/internal/app"
	"hardenora/internal/engine/planner"
	"hardenora/internal/engine/txn"
	"hardenora/internal/policy"
)

func TestLowRiskApplyIsIdempotentAndRollbackRemovesNewFile(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "etc/os-release"), "ID=ubuntu\nVERSION_ID=24.04\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n")
	write(t, filepath.Join(root, "proc/sys/kernel/osrelease"), "6.8.0\n")
	write(t, filepath.Join(root, "proc/sys/kernel/randomize_va_space"), "0\n")
	if err := os.MkdirAll(filepath.Join(root, "etc/sysctl.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	proc := filepath.Join(root, "proc/sys/kernel/randomize_va_space")
	fake := &runner.Fake{
		Paths: map[string]string{"sysctl": "/usr/sbin/sysctl"},
		Out: map[string]runner.Result{
			"sysctl -p " + action.ManagedSysctlPath: {},
		},
		Hook: func(name string, args []string) error {
			if name == "sysctl" && len(args) == 2 && args[0] == "-p" {
				return os.WriteFile(proc, []byte("2\n"), 0o644)
			}
			return nil
		},
	}
	svc := app.Service{
		FS:       fsys.RootFS{Root: root},
		Run:      fake,
		EUID:     0,
		StateDir: filepath.Join(root, "state"),
	}
	ctx := context.Background()
	sel, err := policy.Builtin("balanced", nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, _, err := svc.Plan(ctx, sel, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !planner.Executable(plan) {
		t.Fatalf("expected an executable plan, actions=%d blockers=%v", len(plan.Actions), plan.Blockers)
	}
	path := filepath.Join(root, "plan.json")
	if err := os.WriteFile(path, mustJSON(t, plan), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := svc.Apply(ctx, path, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.Record.Status != txn.Committed {
		t.Fatalf("status %s %s", res.Record.Status, res.Record.Error)
	}
	again, _, err := svc.Plan(ctx, sel, []string{"kernel"})
	if err != nil {
		t.Fatal(err)
	}
	if planner.Executable(again) {
		t.Fatal("second plan still changes the host")
	}
	rolled, err := svc.Rollback(ctx, res.Record.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if rolled.Status != txn.RolledBack {
		t.Fatalf("rollback %s %s", rolled.Status, rolled.Error)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/sysctl.d/99-hardenora.conf")); !os.IsNotExist(err) {
		t.Fatalf("managed file still present: %v", err)
	}
}

func TestDryRunDoesNotWrite(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "etc/os-release"), "ID=ubuntu\nVERSION_ID=24.04\n")
	write(t, filepath.Join(root, "proc/sys/kernel/randomize_va_space"), "0\n")
	svc := app.Service{FS: fsys.RootFS{Root: root}, Run: &runner.Fake{}, EUID: 0, StateDir: filepath.Join(root, "state")}
	sel, _ := policy.Builtin("balanced", nil)
	plan, _, err := svc.Plan(context.Background(), sel, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "plan.json")
	if err := os.WriteFile(path, mustJSON(t, plan), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Apply(context.Background(), path, true, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/sysctl.d/99-hardenora.conf")); !os.IsNotExist(err) {
		t.Fatal("dry-run wrote a file")
	}
}

func TestSymlinkTargetIsRefused(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "etc/os-release"), "ID=ubuntu\nVERSION_ID=24.04\n")
	write(t, filepath.Join(root, "proc/sys/kernel/randomize_va_space"), "0\n")
	if err := os.MkdirAll(filepath.Join(root, "etc/sysctl.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside")
	write(t, outside, "nope\n")
	if err := os.Symlink(outside, filepath.Join(root, "etc/sysctl.d/99-hardenora.conf")); err != nil {
		t.Fatal(err)
	}
	fake := &runner.Fake{Paths: map[string]string{"sysctl": "/usr/sbin/sysctl"}, Out: map[string]runner.Result{
		"sysctl -p " + action.ManagedSysctlPath: {},
	}}
	svc := app.Service{FS: fsys.RootFS{Root: root}, Run: fake, EUID: 0, StateDir: filepath.Join(root, "state")}
	sel, _ := policy.Builtin("balanced", nil)
	plan, _, err := svc.Plan(context.Background(), sel, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "plan.json")
	_ = os.WriteFile(path, mustJSON(t, plan), 0o600)
	if _, err := svc.Apply(context.Background(), path, false, true); err == nil {
		t.Fatal("symlink apply succeeded")
	}
	b, err := os.ReadFile(outside)
	if err != nil || string(b) != "nope\n" {
		t.Fatalf("outside file changed: %s %v", b, err)
	}
}

func TestRollbackRestoresPreviousBytes(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "etc/os-release"), "ID=ubuntu\nVERSION_ID=24.04\n")
	write(t, filepath.Join(root, "proc/sys/kernel/randomize_va_space"), "0\n")
	managed := filepath.Join(root, "etc/sysctl.d/99-hardenora.conf")
	write(t, managed, "kernel.randomize_va_space = 0\n")
	proc := filepath.Join(root, "proc/sys/kernel/randomize_va_space")
	fake := sysctlFake(proc)
	svc := app.Service{FS: fsys.RootFS{Root: root}, Run: fake, EUID: 0, StateDir: filepath.Join(root, "state")}
	sel, _ := policy.Builtin("balanced", nil)
	plan, _, err := svc.Plan(context.Background(), sel, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "plan.json")
	if err := os.WriteFile(path, mustJSON(t, plan), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := svc.Apply(context.Background(), path, false, true)
	if err != nil {
		t.Fatal(err)
	}
	rolled, err := svc.Rollback(context.Background(), res.Record.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if rolled.Status != txn.RolledBack {
		t.Fatalf("%s %s", rolled.Status, rolled.Error)
	}
	body, err := os.ReadFile(managed)
	if err != nil || string(body) != "kernel.randomize_va_space = 0\n" {
		t.Fatalf("restored %q %v", body, err)
	}
}

func TestRollbackRefusesExternalDrift(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "etc/os-release"), "ID=ubuntu\nVERSION_ID=24.04\n")
	write(t, filepath.Join(root, "proc/sys/kernel/randomize_va_space"), "0\n")
	if err := os.MkdirAll(filepath.Join(root, "etc/sysctl.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	proc := filepath.Join(root, "proc/sys/kernel/randomize_va_space")
	svc := app.Service{FS: fsys.RootFS{Root: root}, Run: sysctlFake(proc), EUID: 0, StateDir: filepath.Join(root, "state")}
	sel, _ := policy.Builtin("balanced", nil)
	plan, _, err := svc.Plan(context.Background(), sel, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "plan.json")
	if err := os.WriteFile(path, mustJSON(t, plan), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := svc.Apply(context.Background(), path, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/sysctl.d/99-hardenora.conf"), []byte("edited\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rolled, err := svc.Rollback(context.Background(), res.Record.ID, false)
	if err == nil || rolled.Status != txn.RecoveryRequired {
		t.Fatalf("status %s err %v", rolled.Status, err)
	}
}

func TestValidationFailureRollsBackNewFile(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "etc/os-release"), "ID=ubuntu\nVERSION_ID=24.04\n")
	write(t, filepath.Join(root, "proc/sys/kernel/randomize_va_space"), "0\n")
	if err := os.MkdirAll(filepath.Join(root, "etc/sysctl.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	fake := &runner.Fake{
		Paths: map[string]string{"sysctl": "/usr/sbin/sysctl"},
		Out:   map[string]runner.Result{"sysctl -p " + action.ManagedSysctlPath: {}},
	}
	svc := app.Service{FS: fsys.RootFS{Root: root}, Run: fake, EUID: 0, StateDir: filepath.Join(root, "state")}
	sel, _ := policy.Builtin("balanced", nil)
	plan, _, err := svc.Plan(context.Background(), sel, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "plan.json")
	if err := os.WriteFile(path, mustJSON(t, plan), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := svc.Apply(context.Background(), path, false, true)
	if err == nil {
		t.Fatal("validation failure was reported as success")
	}
	if res.Record.Status != txn.RolledBack {
		t.Fatalf("status %s %s", res.Record.Status, res.Record.Error)
	}
	if _, statErr := os.Stat(filepath.Join(root, "etc/sysctl.d/99-hardenora.conf")); !os.IsNotExist(statErr) {
		t.Fatal("rolled-back file still exists")
	}
}

func sysctlFake(proc string) *runner.Fake {
	return &runner.Fake{
		Paths: map[string]string{"sysctl": "/usr/sbin/sysctl"},
		Out:   map[string]runner.Result{"sysctl -p " + action.ManagedSysctlPath: {}},
		Hook: func(name string, args []string) error {
			if name == "sysctl" && len(args) == 2 && args[0] == "-p" {
				return os.WriteFile(proc, []byte("2\n"), 0o644)
			}
			return nil
		},
	}
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustJSON(t *testing.T, plan planner.Plan) []byte {
	t.Helper()
	b, err := os.ReadFile("/dev/null")
	_ = b
	encoded, err := jsonMarshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
