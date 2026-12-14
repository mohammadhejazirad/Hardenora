package executor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"hardenora/internal/action"
	"hardenora/internal/adapters/fsys"
	"hardenora/internal/engine/txn"
	"hardenora/internal/exitcode"
	"hardenora/internal/hostview"
	"hardenora/internal/platform"
	"hardenora/internal/rules"
)

// applyAllowed refuses host changes on unverified, immutable, EOL, unknown,
// container, and live-root targets. --yes is not this check.
func applyAllowed(req Request) error {
	snap := req.View.Snap
	if snap.Container != "" {
		return exitcode.New(exitcode.Unsupported, "kernel changes are refused inside a container")
	}
	switch snap.ApplyPolicy {
	case platform.ApplyDenied, platform.ApplyImmutable:
		return exitcode.New(exitcode.Unsupported, "Apply is disabled for this platform")
	case platform.ApplyLowRisk:
		return nil
	}
	if !req.Experimental {
		return exitcode.New(exitcode.Unsupported, "this distribution is not verified; experimental apply requires --experimental and is refused on a live root")
	}
	if req.FS.Root == "" || req.FS.Root == "/" {
		return exitcode.New(exitcode.Preflight, "experimental apply is refused on the live host")
	}
	if snap.Support != platform.SupportExperimental {
		return exitcode.New(exitcode.Unsupported, "experimental apply is not available for this platform")
	}
	return nil
}

func snapshotRuntime(ctx context.Context, view hostview.View, params map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(params))
	for key := range params {
		if !rules.AllowlistedKey(key) {
			return nil, fmt.Errorf("sysctl %s is not allowlisted", key)
		}
		got, err := view.Sysctl(ctx, key)
		if err != nil {
			return nil, err
		}
		if !plainInt(got) {
			return nil, fmt.Errorf("runtime value for %s is not a plain integer", key)
		}
		out[key] = got
	}
	if len(out) == 0 {
		return nil, errors.New("no runtime values to record")
	}
	return out, nil
}

// Restore rolls back the managed sysctl file and the recorded runtime values.
// rolled_back is stored only when every recorded value matches after the write.
func Restore(ctx context.Context, fs fsys.RootFS, store txn.Store, rec txn.Record) (txn.Record, error) {
	if err := ctx.Err(); err != nil {
		return failRestore(store, rec, "rollback context is already cancelled")
	}
	if !txn.ValidID(rec.ID) {
		return failRestore(store, rec, "transaction id is not valid")
	}
	if rec.ManagedPath != "" && rec.ManagedPath != action.ManagedSysctlPath {
		return failRestore(store, rec, "journal path is not the managed sysctl file")
	}
	backupPath, err := store.BackupFile(rec.ID)
	if err != nil {
		return failRestore(store, rec, err.Error())
	}
	backup, err := os.ReadFile(backupPath)
	if err != nil {
		return failRestore(store, rec, "backup is unreadable")
	}
	if sha(backup) != rec.BeforeSHA256 {
		return failRestore(store, rec, "backup hash does not match the journal")
	}
	current, readErr := fs.ReadFile(action.ManagedSysctlPath)
	missing := errors.Is(readErr, os.ErrNotExist)
	if readErr != nil && !missing {
		return failRestore(store, rec, "rollback could not read the managed file")
	}
	currentHash := sha(nil)
	if !missing {
		currentHash = sha(current)
	}
	if rec.AfterSHA256 != "" && currentHash != rec.AfterSHA256 && currentHash != rec.BeforeSHA256 {
		return failRestore(store, rec, "managed file changed outside this transaction; automatic rollback was refused")
	}
	if !rec.Existed {
		if err := removeFile(fs, action.ManagedSysctlPath); err != nil {
			return failRestore(store, rec, err.Error())
		}
	} else if err := fs.AtomicWrite(action.ManagedSysctlPath, backup, os.FileMode(rec.Mode)); err != nil {
		return failRestore(store, rec, err.Error())
	}
	if rec.Existed {
		restored, err := fs.ReadFile(action.ManagedSysctlPath)
		if err != nil || sha(restored) != rec.BeforeSHA256 {
			return failRestore(store, rec, "restored content does not match the backup hash")
		}
	}
	if len(rec.RuntimeBefore) == 0 {
		return failRestore(store, rec, "runtime snapshot is missing; refusing to report rolled_back")
	}
	for key, want := range rec.RuntimeBefore {
		if !rules.AllowlistedKey(key) || !plainInt(want) {
			return failRestore(store, rec, "runtime snapshot contains a value that is not allowlisted")
		}
		if err := writeProc(fs, key, want); err != nil {
			return failRestore(store, rec, "runtime restore failed for "+key)
		}
		got, err := readProc(fs, key)
		if err != nil || got != want {
			return failRestore(store, rec, "runtime value was not restored for "+key)
		}
	}
	rec.Status = txn.RolledBack
	rec.Error = ""
	if err := store.Save(rec); err != nil {
		return rec, err
	}
	return rec, nil
}

func failRestore(store txn.Store, rec txn.Record, msg string) (txn.Record, error) {
	rec.Status = txn.RecoveryRequired
	rec.Error = msg
	if err := store.Save(rec); err != nil {
		return rec, exitcode.Wrap(exitcode.Recovery, msg, err)
	}
	return rec, exitcode.New(exitcode.Recovery, msg)
}

func writeProc(fs fsys.RootFS, key, value string) error {
	logical, err := procLogical(key)
	if err != nil {
		return err
	}
	return fs.WriteInPlace(logical, []byte(value+"\n"))
}

func readProc(fs fsys.RootFS, key string) (string, error) {
	logical, err := procLogical(key)
	if err != nil {
		return "", err
	}
	b, err := fs.ReadFile(logical)
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return "", errors.New("empty sysctl value")
	}
	return fields[0], nil
}

func procLogical(key string) (string, error) {
	if !rules.AllowlistedKey(key) || strings.Contains(key, "/") || strings.Contains(key, "..") {
		return "", errors.New("sysctl key is not allowlisted")
	}
	return "/proc/sys/" + strings.ReplaceAll(key, ".", "/"), nil
}

func plainInt(v string) bool {
	if v == "" || len(v) > 4 {
		return false
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
