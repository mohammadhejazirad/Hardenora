package rules

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"hardenora/internal/adapters/fsys"
	"hardenora/internal/adapters/runner"
	"hardenora/internal/finding"
	"hardenora/internal/hostview"
)

func TestPAMNullokIsFailAndCleanIsPass(t *testing.T) {
	rule, ok := ByID("ACC-008")
	if !ok {
		t.Fatal("missing ACC-008")
	}
	bad := fixture(t, map[string]string{
		"/etc/pam.d/common-password": "password sufficient pam_unix.so nullok\n",
	})
	got := rule.Audit(context.Background(), bad)
	if got.Status != finding.StatusFail || got.ManualSteps == "" {
		t.Fatalf("%+v", got)
	}
	good := fixture(t, map[string]string{
		"/etc/pam.d/common-password": "password sufficient pam_unix.so sha512\n",
	})
	got = rule.Audit(context.Background(), good)
	if got.Status != finding.StatusPass {
		t.Fatalf("%+v", got)
	}
}

func TestSSHMatchWithoutEffectiveIsUnknown(t *testing.T) {
	rule, ok := ByID("SSH-001")
	if !ok {
		t.Fatal("missing SSH-001")
	}
	view := fixture(t, map[string]string{
		"/etc/ssh/sshd_config": "PermitRootLogin no\nMatch User root\n    PasswordAuthentication yes\n",
	})
	got := rule.Audit(context.Background(), view)
	if got.Status != finding.StatusUnknown {
		t.Fatalf("status %s evidence %+v", got.Status, got.Evidence)
	}
}

func TestDeprecatedKexIsWarningNotApplied(t *testing.T) {
	rule, _ := ByID("SSH-009")
	fake := &runner.Fake{
		Paths: map[string]string{"sshd": "/usr/sbin/sshd"},
		Out: map[string]runner.Result{
			"sshd -T": {Stdout: "kexalgorithms curve25519-sha256,diffie-hellman-group14-sha1\n"},
		},
	}
	view := fixture(t, map[string]string{"/etc/ssh/sshd_config": "Port 22\n"})
	view.Run = fake
	got := rule.Audit(context.Background(), view)
	if got.Status != finding.StatusWarning {
		t.Fatalf("%+v", got)
	}
	set, err := rule.Plan(context.Background(), view, got)
	if err != nil {
		t.Fatal(err)
	}
	for _, act := range set.Actions {
		if act.ChangesHost {
			t.Fatal("ssh kex planned a host change")
		}
	}
}

func TestLogrotateAndFail2banDoNotChangeHost(t *testing.T) {
	logRule, _ := ByID("LOG-004")
	view := fixture(t, map[string]string{"/var/log/.keep": ""})
	got := logRule.Audit(context.Background(), view)
	if got.Status != finding.StatusWarning {
		t.Fatalf("logrotate %+v", got)
	}
	ban, _ := ByID("SVC-003")
	sshView := fixture(t, map[string]string{"/etc/ssh/sshd_config": "Port 22\n"})
	got = ban.Audit(context.Background(), sshView)
	if got.Status != finding.StatusWarning {
		t.Fatalf("fail2ban %+v", got)
	}
	if _, err := os.Stat(filepath.Join(sshView.FS.(fsys.RootFS).Root, "etc/ssh/sshd_config")); err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T, files map[string]string) hostview.View {
	t.Helper()
	root := t.TempDir()
	for logical, body := range files {
		path := filepath.Join(root, filepath.FromSlash(stringsTrim(logical)))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return hostview.View{FS: fsys.RootFS{Root: root}, Run: &runner.Fake{}}
}

func stringsTrim(logical string) string {
	if len(logical) > 0 && logical[0] == '/' {
		return logical[1:]
	}
	return logical
}
