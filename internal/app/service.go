// Package app is the use-case layer shared by the CLI and the TUI.
package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"hardenora/internal/adapters/fsys"
	"hardenora/internal/adapters/runner"
	"hardenora/internal/engine/audit"
	"hardenora/internal/engine/executor"
	"hardenora/internal/engine/planner"
	"hardenora/internal/engine/txn"
	"hardenora/internal/exitcode"
	"hardenora/internal/hostview"
	"hardenora/internal/inventory"
	"hardenora/internal/policy"
	"hardenora/internal/rules"
	"hardenora/internal/security"
	"hardenora/internal/version"
)

// Service discovers, audits, plans, and applies through the engines.
type Service struct {
	FS       fsys.RootFS
	Run      runner.Runner
	EUID     int
	StateDir string
	Now      func() time.Time
}

// Default is the live host. It does not apply changes by itself.
func Default() Service {
	euid := os.Geteuid()
	return Service{
		FS:       fsys.RootFS{Root: "/"},
		Run:      runner.Exec{},
		EUID:     euid,
		StateDir: defaultState(euid),
		Now:      func() time.Time { return time.Now().UTC() },
	}
}

func defaultState(euid int) string {
	if euid == 0 {
		return "/var/lib/hardenora"
	}
	if dir := os.Getenv("XDG_STATE_HOME"); dir != "" {
		return filepath.Join(dir, "hardenora")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "hardenora")
	}
	return filepath.Join(home, ".local", "state", "hardenora")
}

func (s Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

func (s Service) view(ctx context.Context, sel policy.Selection) (hostview.View, error) {
	fs := fsys.FS(s.FS)
	snap, err := inventory.Collect(ctx, fs, s.Run, s.EUID)
	if err != nil {
		return hostview.View{}, err
	}
	return hostview.View{Snap: snap, FS: fs, Run: s.Run, Now: s.now(), Policy: sel, ScanRoots: sel.ScanRoots}, nil
}

// Discover returns the read-only inventory.
func (s Service) Discover(ctx context.Context) (inventory.Snapshot, error) {
	sel, err := policy.Builtin("balanced", nil)
	if err != nil {
		return inventory.Snapshot{}, err
	}
	v, err := s.view(ctx, sel)
	if err != nil {
		return inventory.Snapshot{}, err
	}
	return v.Snap, nil
}

// Audit runs the catalog and stores a copy when the state directory is writable.
func (s Service) Audit(ctx context.Context, sel policy.Selection, categories []string) (audit.Result, error) {
	v, err := s.view(ctx, sel)
	if err != nil {
		return audit.Result{}, err
	}
	res, err := audit.Run(ctx, v, sel, categories, version.Version)
	if err != nil {
		return res, err
	}
	_ = s.saveAudit(res)
	return res, nil
}

// Plan builds a review plan. It does not change the host.
func (s Service) Plan(ctx context.Context, sel policy.Selection, categories []string) (planner.Plan, audit.Result, error) {
	v, err := s.view(ctx, sel)
	if err != nil {
		return planner.Plan{}, audit.Result{}, err
	}
	res, err := audit.Run(ctx, v, sel, categories, version.Version)
	if err != nil {
		return planner.Plan{}, res, err
	}
	_ = s.saveAudit(res)
	p, err := planner.Build(ctx, v, sel, res)
	if err != nil {
		return planner.Plan{}, res, err
	}
	return p, res, nil
}

// Apply loads an untrusted plan, rebuilds it, and applies only when the hashes match.
func (s Service) Apply(ctx context.Context, planPath string, dry, yes bool) (executor.Result, error) {
	f, err := os.Open(planPath)
	if err != nil {
		return executor.Result{}, exitcode.Wrap(exitcode.Usage, "cannot open plan", err)
	}
	defer f.Close()
	supplied, err := executor.LoadPlan(f)
	if err != nil {
		return executor.Result{}, exitcode.Wrap(exitcode.Usage, "plan is not valid JSON", err)
	}
	sel := policy.Selection{Profile: supplied.Profile, Roles: supplied.Roles, Hash: supplied.PolicyHash, Connectivity: "offline"}
	if sel.Profile == "" {
		sel.Profile = "balanced"
	}
	v, err := s.view(ctx, sel)
	if err != nil {
		return executor.Result{}, err
	}
	res, err := audit.Run(ctx, v, sel, nil, version.Version)
	if err != nil {
		return executor.Result{}, err
	}
	fresh, err := planner.Build(ctx, v, sel, res)
	if err != nil {
		return executor.Result{}, err
	}
	if fresh.ActionHash != supplied.ActionHash || fresh.Fingerprint != supplied.Fingerprint {
		return executor.Result{}, exitcode.New(exitcode.Preflight, "plan does not match a fresh evaluation of this host")
	}
	return executor.Apply(ctx, executor.Request{
		Plan: fresh, View: v, FS: s.FS, Run: s.Run, StateDir: s.StateDir,
		EUID: s.EUID, Now: s.now(), DryRun: dry, Yes: yes,
	}, &supplied)
}

// Rollback restores a transaction when the managed file still matches this journal.
func (s Service) Rollback(ctx context.Context, id string, dry bool) (txn.Record, error) {
	store := txn.Store{Dir: s.StateDir}
	if err := store.Open(); err != nil {
		return txn.Record{}, err
	}
	rec, err := store.Load(id)
	if err != nil {
		return txn.Record{}, exitcode.Wrap(exitcode.Usage, "transaction was not found", err)
	}
	if dry {
		return rec, nil
	}
	if rec.Status != txn.Committed && rec.Status != txn.Failed && rec.Status != txn.RecoveryRequired && rec.Status != txn.AwaitingConfirmation {
		return rec, exitcode.New(exitcode.Busy, "transaction is not in a rollback-eligible state")
	}
	unlock, err := store.Lock()
	if err != nil {
		return rec, exitcode.New(exitcode.Busy, "another transaction holds the host lock")
	}
	defer unlock()
	current, err := s.FS.ReadFile(rec.ManagedPath)
	if err != nil && rec.Existed {
		rec.Status = txn.RecoveryRequired
		rec.Error = "managed file is not readable"
		_ = store.Save(rec)
		return rec, exitcode.New(exitcode.Recovery, rec.Error)
	}
	if rec.AfterSHA256 != "" && shaOf(current) != rec.AfterSHA256 {
		rec.Status = txn.RecoveryRequired
		rec.Error = "managed file no longer matches this transaction"
		_ = store.Save(rec)
		return rec, exitcode.New(exitcode.Recovery, rec.Error)
	}
	backup, err := os.ReadFile(rec.BackupPath)
	if err != nil {
		rec.Status = txn.RecoveryRequired
		rec.Error = "backup is unreadable"
		_ = store.Save(rec)
		return rec, exitcode.New(exitcode.Recovery, rec.Error)
	}
	rec.Status = txn.RollingBack
	_ = store.Save(rec)
	if !rec.Existed {
		full, err := security.Join(s.FS.Root, rec.ManagedPath)
		if err != nil {
			return rec, err
		}
		if err := os.Remove(full); err != nil && !errors.Is(err, os.ErrNotExist) {
			rec.Status = txn.RecoveryRequired
			rec.Error = err.Error()
			_ = store.Save(rec)
			return rec, exitcode.New(exitcode.Recovery, rec.Error)
		}
	} else if err := s.FS.AtomicWrite(rec.ManagedPath, backup, os.FileMode(rec.Mode)); err != nil {
		rec.Status = txn.RecoveryRequired
		rec.Error = err.Error()
		_ = store.Save(rec)
		return rec, exitcode.New(exitcode.Recovery, rec.Error)
	}
	restored, err := s.FS.ReadFile(rec.ManagedPath)
	if rec.Existed && (err != nil || shaOf(restored) != rec.BeforeSHA256) {
		rec.Status = txn.RecoveryRequired
		rec.Error = "restored content does not match the backup hash"
		_ = store.Save(rec)
		return rec, exitcode.New(exitcode.Recovery, rec.Error)
	}
	rec.Status = txn.RolledBack
	rec.Error = ""
	if err := store.Save(rec); err != nil {
		return rec, err
	}
	_ = ctx
	return rec, nil
}

// Confirm moves a transaction that is waiting for an independent check.
// Low-risk sysctl changes commit inside Apply and do not use this state.
func (s Service) Confirm(id string) (txn.Record, error) {
	store := txn.Store{Dir: s.StateDir}
	rec, err := store.Load(id)
	if err != nil {
		return txn.Record{}, exitcode.Wrap(exitcode.Usage, "transaction was not found", err)
	}
	if rec.Status != txn.AwaitingConfirmation {
		return rec, exitcode.New(exitcode.Busy, "transaction is not awaiting confirmation")
	}
	rec.Status = txn.Committed
	if err := store.Save(rec); err != nil {
		return rec, err
	}
	return rec, nil
}

// History lists stored audits.
func (s Service) History() ([]audit.Result, error) {
	entries, err := os.ReadDir(filepath.Join(s.StateDir, "audits"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []audit.Result
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.StateDir, "audits", e.Name()))
		if err != nil {
			continue
		}
		var res audit.Result
		if json.Unmarshal(b, &res) == nil {
			out = append(out, res)
		}
	}
	return out, nil
}

// LoadAudit reads one stored audit.
func (s Service) LoadAudit(id string) (audit.Result, error) {
	b, err := os.ReadFile(filepath.Join(s.StateDir, "audits", id+".json"))
	if err != nil {
		return audit.Result{}, err
	}
	var res audit.Result
	err = json.Unmarshal(b, &res)
	return res, err
}

func (s Service) saveAudit(res audit.Result) error {
	dir := filepath.Join(s.StateDir, "audits")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, res.AuditID+".json"), append(b, '\n'), 0o600)
}

// Transactions lists journals.
func (s Service) Transactions() ([]txn.Record, error) {
	return txn.Store{Dir: s.StateDir}.List()
}

// SelectionFromFile parses a custom policy.
func SelectionFromFile(path string, now time.Time) (policy.Selection, error) {
	f, err := os.Open(path)
	if err != nil {
		return policy.Selection{}, err
	}
	defer f.Close()
	doc, err := policy.Parse(f, rules.IDs())
	if err != nil {
		return policy.Selection{}, err
	}
	return doc.Select(now), nil
}

func shaOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
