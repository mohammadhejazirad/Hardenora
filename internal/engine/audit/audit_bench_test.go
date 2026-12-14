package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"hardenora/internal/adapters/fsys"
	"hardenora/internal/adapters/runner"
	"hardenora/internal/hostview"
	"hardenora/internal/inventory"
	"hardenora/internal/policy"
)

func BenchmarkAuditFixture(b *testing.B) {
	root := b.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/os-release"), []byte("ID=ubuntu\nVERSION_ID=24.04\n"), 0o644)
	fs := fsys.RootFS{Root: root}
	snap, err := inventory.Collect(context.Background(), fs, &runner.Fake{}, 0)
	if err != nil {
		b.Fatal(err)
	}
	sel, err := policy.Builtin("balanced", nil)
	if err != nil {
		b.Fatal(err)
	}
	view := hostview.View{Snap: snap, FS: fs, Run: &runner.Fake{}, Policy: sel}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Run(context.Background(), view, sel, nil, "bench"); err != nil {
			b.Fatal(err)
		}
	}
}
