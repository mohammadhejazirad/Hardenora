// Package fsys is the filesystem adapter. Writes never follow symlinks.
package fsys

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"hardenora/internal/security"
)

const MaxReadBytes = 1 << 20

// FileInfo is the metadata Hardenora needs. It does not follow the final symlink.
type FileInfo struct {
	Name      string
	Size      int64
	Mode      os.FileMode
	IsDir     bool
	IsSymlink bool
	UID       int
	GID       int
}

// DirEntry is one directory record.
type DirEntry struct {
	Name string
	Mode os.FileMode
	Dir  bool
}

// FS reads a logical absolute tree. Implementations must reject path escape.
type FS interface {
	ReadFile(logical string) ([]byte, error)
	Lstat(logical string) (FileInfo, error)
	ReadDir(logical string) ([]DirEntry, error)
}

// RootFS reads and writes under Root. Root "/" is the live host.
type RootFS struct {
	Root string
}

func (r RootFS) root() string {
	if r.Root == "" {
		return "/"
	}
	return filepath.Clean(r.Root)
}

func (r RootFS) resolve(logical string) (string, error) {
	logical, err := security.CleanLogical(logical)
	if err != nil {
		return "", err
	}
	full, err := security.Join(r.root(), logical)
	if err != nil {
		return "", err
	}
	current := full
	for hop := 0; hop < 4; hop++ {
		fi, err := os.Lstat(current)
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			if !security.Within(r.root(), current) {
				return "", security.ErrEscape
			}
			return current, nil
		}
		target, err := os.Readlink(current)
		if err != nil {
			return "", err
		}
		var next string
		if filepath.IsAbs(target) {
			next, err = security.Join(r.root(), target)
			if err != nil {
				return "", err
			}
		} else {
			next = filepath.Clean(filepath.Join(filepath.Dir(current), target))
			if !security.Within(r.root(), next) {
				return "", security.ErrEscape
			}
		}
		current = next
	}
	return "", fmt.Errorf("too many symlinks for %s", logical)
}

// ReadFile follows a bounded number of symlinks that stay inside the root.
func (r RootFS) ReadFile(logical string) ([]byte, error) {
	path, err := r.resolve(logical)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%s is a directory", logical)
	}
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 8192)
	for int64(len(buf)) <= MaxReadBytes {
		n, rerr := f.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
	}
	if int64(len(buf)) > MaxReadBytes {
		return nil, fmt.Errorf("%s exceeds read limit", logical)
	}
	return buf, nil
}

// Lstat does not follow a symlink at the final path.
func (r RootFS) Lstat(logical string) (FileInfo, error) {
	logical, err := security.CleanLogical(logical)
	if err != nil {
		return FileInfo{}, err
	}
	full, err := security.Join(r.root(), logical)
	if err != nil {
		return FileInfo{}, err
	}
	fi, err := os.Lstat(full)
	if err != nil {
		return FileInfo{}, err
	}
	info := FileInfo{
		Name:      fi.Name(),
		Size:      fi.Size(),
		Mode:      fi.Mode(),
		IsDir:     fi.IsDir(),
		IsSymlink: fi.Mode()&os.ModeSymlink != 0,
		UID:       -1,
		GID:       -1,
	}
	if st, ok := fi.Sys().(*unix.Stat_t); ok {
		info.UID = int(st.Uid)
		info.GID = int(st.Gid)
	}
	return info, nil
}

// ReadDir lists one directory and does not descend through a symlinked directory.
func (r RootFS) ReadDir(logical string) ([]DirEntry, error) {
	logical, err := security.CleanLogical(logical)
	if err != nil {
		return nil, err
	}
	full, err := security.Join(r.root(), logical)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(full)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, security.ErrSymlink
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", logical)
	}
	entries, err := os.ReadDir(full)
	if err != nil {
		return nil, err
	}
	out := make([]DirEntry, 0, len(entries))
	for _, e := range entries {
		mode := os.FileMode(0)
		if info, err := e.Info(); err == nil {
			mode = info.Mode()
		}
		out = append(out, DirEntry{Name: e.Name(), Mode: mode, Dir: e.IsDir()})
	}
	return out, nil
}

// AtomicWrite replaces logical with data without following a final symlink.
// Parent directories must already exist and must not be symlinks.
func (r RootFS) AtomicWrite(logical string, data []byte, mode os.FileMode) error {
	logical, err := security.CleanLogical(logical)
	if err != nil {
		return err
	}
	full, err := security.Join(r.root(), logical)
	if err != nil {
		return err
	}
	if err := rejectSymlinkParents(r.root(), logical); err != nil {
		return err
	}
	if fi, err := os.Lstat(full); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return security.ErrSymlink
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(full)
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("parent is not a real directory")
	}
	df, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer df.Close()
	tmpName := fmt.Sprintf(".hardenora-%d.tmp", os.Getpid())
	tmpPath := filepath.Join(dir, tmpName)
	tf, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tf.Write(data); err != nil {
		tf.Close()
		return err
	}
	if err := tf.Chmod(mode.Perm()); err != nil {
		tf.Close()
		return err
	}
	if err := tf.Sync(); err != nil {
		tf.Close()
		return err
	}
	if err := tf.Close(); err != nil {
		return err
	}
	if err := unix.Renameat(int(df.Fd()), tmpName, int(df.Fd()), filepath.Base(full)); err != nil {
		return err
	}
	if err := unix.Fsync(int(df.Fd())); err != nil {
		return err
	}
	ok = true
	return nil
}

// WriteInPlace replaces the bytes of an existing regular file without
// following a symlink. It is used for /proc/sys values, which cannot be
// replaced with rename.
func (r RootFS) WriteInPlace(logical string, data []byte) error {
	if len(data) == 0 || len(data) > 64 {
		return errors.New("refusing an unexpected in-place write")
	}
	logical, err := security.CleanLogical(logical)
	if err != nil {
		return err
	}
	full, err := security.Join(r.root(), logical)
	if err != nil {
		return err
	}
	if err := rejectSymlinkParents(r.root(), logical); err != nil {
		return err
	}
	f, err := os.OpenFile(full, os.O_WRONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("refusing to write a non-regular file")
	}
	n, err := f.Write(data)
	if err != nil {
		return err
	}
	if err := f.Truncate(int64(n)); err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOTSUP) {
		return err
	}
	return nil
}

func rejectSymlinkParents(root, logical string) error {
	logical = filepath.Clean(logical)
	parts := strings.Split(strings.Trim(logical, "/"), "/")
	if len(parts) == 0 {
		return security.ErrPath
	}
	acc := "/"
	for _, p := range parts[:len(parts)-1] {
		if p == "" {
			continue
		}
		acc = filepath.Join(acc, p)
		full, err := security.Join(root, acc)
		if err != nil {
			return err
		}
		fi, err := os.Lstat(full)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return security.ErrSymlink
		}
	}
	return nil
}
