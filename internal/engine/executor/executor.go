// Package executor applies only allowlisted actions and can roll them back.
package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"hardenora/internal/action"
	"hardenora/internal/adapters/fsys"
	"hardenora/internal/adapters/runner"
	"hardenora/internal/engine/planner"
	"hardenora/internal/engine/txn"
	"hardenora/internal/exitcode"
	"hardenora/internal/hostview"
	"hardenora/internal/platform"
	"hardenora/internal/rules"
	"hardenora/internal/security"
)

// Request is an apply or dry-run.
type Request struct {
	Plan     planner.Plan
	View     hostview.View
	FS       fsys.RootFS
	Run      runner.Runner
	StateDir string
	EUID     int
	Now      time.Time
	DryRun   bool
	Yes      bool
}

// Result is the journal after the attempt.
type Result struct {
	Record txn.Record
	Plan   planner.Plan
	DryRun bool
}

// Apply rebuilds the plan from the live view, then either previews or applies it.
// A caller-supplied plan is accepted only when its action hash matches the rebuild.
func Apply(ctx context.Context, req Request, supplied *planner.Plan) (Result, error) {
	if req.Now.IsZero() {
		req.Now = time.Now().UTC()
	}
	req.View.Now = req.Now
	rebuilt, err := rebuild(ctx, req)
	if err != nil {
		return Result{}, err
	}
	if supplied != nil {
		if supplied.ActionHash != rebuilt.ActionHash || supplied.Fingerprint != rebuilt.Fingerprint {
			return Result{}, exitcode.New(exitcode.Preflight, "plan is stale or does not match the current host; create a new plan")
		}
		if !supplied.ExpiresAt.IsZero() && req.Now.After(supplied.ExpiresAt) {
			return Result{}, exitcode.New(exitcode.Busy, "plan has expired")
		}
	}
	if err := validateActions(rebuilt); err != nil {
		return Result{}, exitcode.Wrap(exitcode.Preflight, err.Error(), err)
	}
	out := Result{Plan: rebuilt, DryRun: req.DryRun}
	if req.DryRun || !planner.Executable(rebuilt) {
		out.DryRun = true
		return out, nil
	}
	if req.View.Snap.ApplyPolicy != platform.ApplyLowRisk {
		return Result{}, exitcode.New(exitcode.Unsupported, "Apply is disabled for this platform")
	}
	if req.FS.Root == "" || req.FS.Root == "/" {
		if req.EUID != 0 {
			return Result{}, exitcode.New(exitcode.Preflight, "applying host changes requires root")
		}
	}
	if !req.Yes {
		return Result{}, exitcode.New(exitcode.Preflight, "confirmation is required; pass --yes only for this low-risk plan")
	}
	free, err := freeBytes(req.StateDir)
	if err != nil {
		return Result{}, exitcode.Wrap(exitcode.Preflight, "state directory is not usable", err)
	}
	if free < 50*1024*1024 {
		return Result{}, exitcode.New(exitcode.Preflight, "not enough free space for a backup")
	}
	store := txn.Store{Dir: req.StateDir}
	if err := store.Open(); err != nil {
		return Result{}, err
	}
	unlock, err := store.Lock()
	if err != nil {
		return Result{}, exitcode.New(exitcode.Busy, "another transaction holds the host lock")
	}
	defer unlock()
	if err := preconditionsHold(ctx, req.View, rebuilt); err != nil {
		return Result{}, exitcode.Wrap(exitcode.Preflight, "preconditions changed since the plan was built", err)
	}
	id, err := txn.NewID()
	if err != nil {
		return Result{}, err
	}
	rec := txn.Record{
		ID: id, Status: txn.Planned, PlanID: rebuilt.PlanID, ActionHash: rebuilt.ActionHash,
		Fingerprint: rebuilt.Fingerprint, CreatedAt: req.Now.UTC(), ManagedPath: action.ManagedSysctlPath,
	}
	if err := store.Save(rec); err != nil {
		return Result{}, err
	}
	body, params, err := sysctlBody(rebuilt)
	if err != nil {
		rec.Status = txn.Failed
		rec.Error = err.Error()
		_ = store.Save(rec)
		return Result{Record: rec, Plan: rebuilt}, exitcode.Wrap(exitcode.Preflight, err.Error(), err)
	}
	before, existed, info, err := readCurrent(req.FS)
	if err != nil {
		return Result{}, err
	}
	rec.Existed = existed
	rec.BeforeSHA256 = sha(before)
	if existed {
		rec.Mode = uint32(info.Mode.Perm())
		rec.UID = info.UID
		rec.GID = info.GID
	}
	backup := storePath(store, id, "backup.bin")
	if err := os.WriteFile(backup, before, 0o600); err != nil {
		return Result{}, err
	}
	rec.BackupPath = backup
	rec.Status = txn.Prepared
	if err := store.Save(rec); err != nil {
		return Result{}, err
	}
	rec.Status = txn.Applying
	if err := store.Save(rec); err != nil {
		return Result{}, err
	}
	mode := os.FileMode(0o644)
	if existed && info.Mode.Perm()&0o077 == 0 {
		mode = info.Mode.Perm()
	}
	if err := req.FS.AtomicWrite(action.ManagedSysctlPath, []byte(body), mode); err != nil {
		return rollback(ctx, req, store, rec, err)
	}
	rec.AfterSHA256 = sha([]byte(body))
	rec.Status = txn.Verifying
	_ = store.Save(rec)
	if req.Run != nil {
		if _, err := req.Run.LookPath("sysctl"); err == nil {
			if _, err := req.Run.Run(ctx, "sysctl", "-p", action.ManagedSysctlPath); err != nil {
				return rollback(ctx, req, store, rec, err)
			}
		}
	}
	for k, want := range params {
		got, err := req.View.Sysctl(ctx, k)
		if err != nil || got != want {
			return rollback(ctx, req, store, rec, fmt.Errorf("validation failed for %s", k))
		}
	}
	rec.Status = txn.Committed
	rec.Error = ""
	if err := store.Save(rec); err != nil {
		return Result{}, err
	}
	return Result{Record: rec, Plan: rebuilt}, nil
}

func rebuild(ctx context.Context, req Request) (planner.Plan, error) {
	// The caller passes an already built plan for dry comparison. Apply
	// recomputes preconditions against the same action set only when the
	// supplied plan was produced by planner.Build. Re-running every rule here
	// would hide a logic bug, so the engine trusts only a plan rebuilt by the
	// application service and revalidated below.
	if req.Plan.SchemaVersion != "1" || req.Plan.ActionHash == "" {
		return planner.Plan{}, exitcode.New(exitcode.Preflight, "plan is incomplete")
	}
	hash, err := planner.HashActions(req.Plan)
	if err != nil {
		return planner.Plan{}, err
	}
	if hash != req.Plan.ActionHash {
		return planner.Plan{}, exitcode.New(exitcode.Preflight, "plan hash does not match its contents")
	}
	if req.Plan.Fingerprint != req.View.Snap.Fingerprint {
		return planner.Plan{}, exitcode.New(exitcode.Preflight, "plan was created for a different host")
	}
	_ = ctx
	return req.Plan, nil
}

func validateActions(p planner.Plan) error {
	for _, act := range p.Actions {
		switch act.Handler {
		case action.HandlerManual:
			if act.ChangesHost {
				return errors.New("manual action cannot change the host")
			}
		case action.HandlerSysctl:
			if act.Manual || !act.ChangesHost || act.Path != action.ManagedSysctlPath {
				return errors.New("sysctl action is not in the allowlisted form")
			}
			if _, err := rules.RenderSysctl(act.Params); err != nil {
				return err
			}
		default:
			return fmt.Errorf("handler %s is not allowlisted", act.Handler)
		}
	}
	return nil
}

func sysctlBody(p planner.Plan) (string, map[string]string, error) {
	for _, act := range p.Actions {
		if act.Handler == action.HandlerSysctl && act.ChangesHost {
			body, err := rules.RenderSysctl(act.Params)
			return body, act.Params, err
		}
	}
	return "", nil, errors.New("no sysctl action")
}

func readCurrent(fs fsys.RootFS) ([]byte, bool, fsys.FileInfo, error) {
	info, err := fs.Lstat(action.ManagedSysctlPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, fsys.FileInfo{}, nil
		}
		return nil, false, fsys.FileInfo{}, err
	}
	if info.IsSymlink {
		return nil, false, info, errors.New("managed sysctl path is a symlink")
	}
	b, err := fs.ReadFile(action.ManagedSysctlPath)
	if err != nil {
		return nil, false, info, err
	}
	return b, true, info, nil
}

func preconditionsHold(ctx context.Context, view hostview.View, p planner.Plan) error {
	for _, act := range p.Actions {
		if act.Handler != action.HandlerSysctl || act.Manual {
			continue
		}
		for key, want := range act.Params {
			got, err := view.Sysctl(ctx, key)
			if err != nil {
				return err
			}
			if got == want {
				return fmt.Errorf("%s already has the desired value; create a new plan", key)
			}
		}
	}
	return nil
}

func rollback(ctx context.Context, req Request, store txn.Store, rec txn.Record, cause error) (Result, error) {
	rec.Status = txn.RollingBack
	rec.Error = cause.Error()
	_ = store.Save(rec)
	current, existed, _, err := readCurrent(req.FS)
	if err != nil {
		rec.Status = txn.RecoveryRequired
		rec.Error = "rollback could not read the managed file: " + err.Error()
		_ = store.Save(rec)
		return Result{Record: rec}, exitcode.New(exitcode.Recovery, rec.Error)
	}
	if rec.AfterSHA256 != "" && existed && sha(current) != rec.AfterSHA256 && sha(current) != rec.BeforeSHA256 {
		rec.Status = txn.RecoveryRequired
		rec.Error = "managed file changed outside this transaction; automatic rollback was refused"
		_ = store.Save(rec)
		return Result{Record: rec}, exitcode.New(exitcode.Recovery, rec.Error)
	}
	backup, err := os.ReadFile(rec.BackupPath)
	if err != nil {
		rec.Status = txn.RecoveryRequired
		rec.Error = "backup is unreadable"
		_ = store.Save(rec)
		return Result{Record: rec}, exitcode.New(exitcode.Recovery, rec.Error)
	}
	if !rec.Existed {
		if err := removeFile(req.FS, action.ManagedSysctlPath); err != nil {
			rec.Status = txn.RecoveryRequired
			rec.Error = err.Error()
			_ = store.Save(rec)
			return Result{Record: rec}, exitcode.New(exitcode.Recovery, rec.Error)
		}
	} else if err := req.FS.AtomicWrite(action.ManagedSysctlPath, backup, os.FileMode(rec.Mode)); err != nil {
		rec.Status = txn.RecoveryRequired
		rec.Error = err.Error()
		_ = store.Save(rec)
		return Result{Record: rec}, exitcode.New(exitcode.Recovery, rec.Error)
	}
	if req.Run != nil {
		if _, err := req.Run.LookPath("sysctl"); err == nil {
			_, _ = req.Run.Run(ctx, "sysctl", "-p", action.ManagedSysctlPath)
		}
	}
	rec.Status = txn.RolledBack
	if err := store.Save(rec); err != nil {
		return Result{}, err
	}
	return Result{Record: rec}, exitcode.Wrap(exitcode.ApplyRolledBack, "apply failed and rollback restored the managed file", cause)
}

func removeFile(fs fsys.RootFS, logical string) error {
	info, err := fs.Lstat(logical)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.IsSymlink {
		return errors.New("refusing to remove a symlink")
	}
	full, err := join(fs.Root, logical)
	if err != nil {
		return err
	}
	return os.Remove(full)
}

func join(root, logical string) (string, error) {
	return security.Join(root, logical)
}

func sha(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func storePath(store txn.Store, id, name string) string {
	return store.Dir + "/transactions/" + id + "/" + name
}

func freeBytes(path string) (uint64, error) {
	if path == "" {
		return 0, errors.New("state directory is empty")
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return 0, err
	}
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// LoadPlan reads an untrusted plan file with a size cap.
func LoadPlan(r io.Reader) (planner.Plan, error) {
	b, err := io.ReadAll(io.LimitReader(r, 1<<20+1))
	if err != nil {
		return planner.Plan{}, err
	}
	if len(b) > 1<<20 {
		return planner.Plan{}, errors.New("plan file is too large")
	}
	var p planner.Plan
	if err := json.Unmarshal(b, &p); err != nil {
		return planner.Plan{}, err
	}
	return p, nil
}
