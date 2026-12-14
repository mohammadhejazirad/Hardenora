package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"hardenora/internal/adapters/fsys"
	"hardenora/internal/adapters/runner"
	"hardenora/internal/finding"
	"hardenora/internal/hostview"
	"hardenora/internal/inventory"
	"hardenora/internal/policy"
)

func TestExceptionDoesNotTurnPassIntoAnythingElse(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc/os-release"), "ID=ubuntu\nVERSION_ID=24.04\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n")
	mustWrite(t, filepath.Join(root, "proc/sys/kernel/randomize_va_space"), "0\n")
	fs := fsys.RootFS{Root: root}
	snap, err := inventory.Collect(context.Background(), fs, &runner.Fake{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour)
	sel := policy.Selection{
		Profile: "balanced",
		Exceptions: []policy.Exception{
			{RuleID: "OS-001", Reason: "keep", Owner: "ops", Expires: exp},
			{RuleID: "KRN-001", Reason: "lab", Owner: "ops", Expires: exp},
		},
	}
	res, err := Run(context.Background(), hostview.View{Snap: snap, FS: fs, Run: &runner.Fake{}, Policy: sel}, sel, []string{"os", "kernel"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	status := map[string]string{}
	for _, f := range res.Findings {
		status[f.RuleID] = f.Status
	}
	if status["OS-001"] != finding.StatusPass {
		t.Fatalf("pass became %s", status["OS-001"])
	}
	if status["KRN-001"] != finding.StatusExcepted {
		t.Fatalf("fail became %s", status["KRN-001"])
	}
}

func TestAuditDoesNotCreateSysctlFile(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc/os-release"), "ID=ubuntu\nVERSION_ID=24.04\n")
	mustWrite(t, filepath.Join(root, "proc/sys/kernel/randomize_va_space"), "0\n")
	fs := fsys.RootFS{Root: root}
	snap, err := inventory.Collect(context.Background(), fs, &runner.Fake{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	sel, err := policy.Builtin("balanced", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), hostview.View{Snap: snap, FS: fs, Run: &runner.Fake{}}, sel, nil, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/sysctl.d/99-hardenora.conf")); !os.IsNotExist(err) {
		t.Fatal("audit created the managed sysctl file")
	}
}

func mustWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}
