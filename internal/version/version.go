// Package version reports the Hardenora build identity.
package version

import (
	"os"
	"runtime"
	"strings"
)

// Version is the product version. Release builds override it from the
// VERSION file with -ldflags. 1.0.0 is reserved for a release whose VM and
// recovery gates have actually passed.
var (
	Version = "0.5.0-alpha"
	Commit  = "unknown"
	Date    = "unknown"
	Channel = ""
)

// Summary is the version document printed by `hardenora version`.
func Summary(goVersion string) map[string]string {
	return map[string]string{
		"schema_version": "1",
		"name":           "hardenora",
		"version":        Version,
		"commit":         Commit,
		"date":           Date,
		"go":             goVersion,
		"os":             runtime.GOOS,
		"arch":           runtime.GOARCH,
		"channel":        ResolvedChannel(),
	}
}

// ResolvedChannel reports the release channel. A successful build does not
// promote an alpha or beta version to stable.
func ResolvedChannel() string {
	if Channel != "" && Channel != "unknown" {
		return Channel
	}
	return ChannelOf(Version)
}

// ChannelOf classifies a semantic version. Unknown suffixes are not stable.
func ChannelOf(v string) string {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if v == "" || strings.Contains(v, "+") {
		return "unknown"
	}
	base, pre, ok := strings.Cut(v, "-")
	parts := strings.Split(base, ".")
	if !ok {
		if len(parts) != 3 {
			return "unknown"
		}
		return "stable"
	}
	id := strings.Split(pre, ".")[0]
	switch id {
	case "alpha", "beta", "rc", "dev":
		return id
	default:
		return "unknown"
	}
}

// FileVersion reads the repository VERSION file.
func FileVersion(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}
