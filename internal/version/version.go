// Package version reports the Hardenora build identity.
package version

// Version is the product version. It follows the roadmap in PROJECT_SPEC
// section 17. 1.0.0 is reserved for a release whose VM and recovery gates
// have actually passed.
var Version = "0.5.0-alpha"

// Commit and Date are overridden with -ldflags at release build time.
var (
	Commit = "unknown"
	Date   = "unknown"
)

// GoVersion is filled by the caller from runtime.Version when displayed.
func Summary(goVersion string) map[string]string {
	return map[string]string{
		"schema_version": "1",
		"name":           "hardenora",
		"version":        Version,
		"commit":         Commit,
		"date":           Date,
		"go":             goVersion,
	}
}
