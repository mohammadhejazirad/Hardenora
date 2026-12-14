package security

import (
	"errors"
	"path/filepath"
	"strings"
)

var (
	ErrPath       = errors.New("invalid path")
	ErrEscape     = errors.New("path escapes root")
	ErrSymlink    = errors.New("symlink is not allowed")
	ErrNotRegular = errors.New("not a regular file")
)

// CleanLogical requires an absolute path and rejects traversal and NUL.
func CleanLogical(logical string) (string, error) {
	if logical == "" || strings.ContainsRune(logical, 0) {
		return "", ErrPath
	}
	if !strings.HasPrefix(logical, "/") {
		return "", ErrPath
	}
	c := filepath.Clean(logical)
	if c == "." || !strings.HasPrefix(c, "/") {
		return "", ErrEscape
	}
	if c != "/" && strings.Contains(c, "..") {
		return "", ErrEscape
	}
	return c, nil
}

// Within reports whether path is root or a descendant of root.
func Within(root, path string) bool {
	root = filepath.Clean(root)
	path = filepath.Clean(path)
	if root == "/" {
		return strings.HasPrefix(path, "/")
	}
	return path == root || strings.HasPrefix(path, root+string(filepath.Separator))
}

// Join maps a logical absolute path onto a filesystem root.
func Join(root, logical string) (string, error) {
	logical, err := CleanLogical(logical)
	if err != nil {
		return "", err
	}
	if root == "" || root == "/" {
		return logical, nil
	}
	root = filepath.Clean(root)
	full := filepath.Join(root, strings.TrimPrefix(logical, "/"))
	if !Within(root, full) {
		return "", ErrEscape
	}
	return full, nil
}
