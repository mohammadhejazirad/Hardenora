// Package hostview is the read-only view rules use to inspect a host.
package hostview

import (
	"context"
	"strconv"
	"strings"
	"time"

	"hardenora/internal/adapters/fsys"
	"hardenora/internal/adapters/runner"
	"hardenora/internal/inventory"
	"hardenora/internal/policy"
)

// View binds a snapshot to filesystem and command adapters.
type View struct {
	Snap inventory.Snapshot
	FS   fsys.FS
	Run  runner.Runner
	Now  time.Time
	// ScanRoots limits application discovery. Empty uses the built-in defaults.
	ScanRoots []string
	Policy    policy.Selection
}

// Read returns a file body or an error. Callers must not treat an error as Pass.
func (v View) Read(logical string) ([]byte, error) {
	if v.FS == nil {
		return nil, osMissing("filesystem")
	}
	return v.FS.ReadFile(logical)
}

// Lstat returns final-symlink-aware metadata.
func (v View) Lstat(logical string) (fsys.FileInfo, error) {
	if v.FS == nil {
		return fsys.FileInfo{}, osMissing("filesystem")
	}
	return v.FS.Lstat(logical)
}

// ReadDir lists one directory.
func (v View) ReadDir(logical string) ([]fsys.DirEntry, error) {
	if v.FS == nil {
		return nil, osMissing("filesystem")
	}
	return v.FS.ReadDir(logical)
}

// Sysctl reads /proc/sys first and falls back to an allowlisted sysctl -n.
func (v View) Sysctl(ctx context.Context, key string) (string, error) {
	path := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
	if v.FS != nil {
		if b, err := v.FS.ReadFile(path); err == nil {
			return strings.TrimSpace(string(b)), nil
		}
	}
	if v.Run == nil {
		return "", osMissing("sysctl")
	}
	res, err := v.Run.Run(ctx, "sysctl", "-n", key)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(res.Stdout), nil
}

// SysctlInt parses a sysctl integer.
func (v View) SysctlInt(ctx context.Context, key string) (int, error) {
	s, err := v.Sysctl(ctx, key)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(s))
}

// Command runs an allowlisted program.
func (v View) Command(ctx context.Context, name string, args ...string) (runner.Result, error) {
	if v.Run == nil {
		return runner.Result{}, osMissing("runner")
	}
	return v.Run.Run(ctx, name, args...)
}

// HasTool reports whether the fixed PATH contains name.
func (v View) HasTool(name string) bool {
	if v.Run == nil {
		return false
	}
	_, err := v.Run.LookPath(name)
	return err == nil
}

type missing string

func (m missing) Error() string { return string(m) + " is not available" }

func osMissing(what string) error { return missing(what) }
