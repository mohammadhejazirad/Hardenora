// Package runner executes allowlisted programs with separate arguments.
// Shell interpolation is not available.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"hardenora/internal/security"
)

const (
	outputLimit = 256 * 1024
	safePATH    = "/usr/sbin:/usr/bin:/sbin:/bin"
)

var keyPattern = regexp.MustCompile(`^[a-z0-9._]+$`)
var unitPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9@._:-]*$`)

// Result is bounded, sanitized command output.
type Result struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Runner looks up and runs a program.
type Runner interface {
	LookPath(name string) (string, error)
	Run(ctx context.Context, name string, args ...string) (Result, error)
}

// ExitError is a non-zero wait status with the collected output.
type ExitError struct {
	Name string
	Code int
	Result
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("%s exited %d", e.Name, e.Code)
}

// Exec is the production runner. PATH is fixed and arguments are allowlisted.
type Exec struct{}

func (Exec) LookPath(name string) (string, error) {
	if err := validateName(name); err != nil {
		return "", err
	}
	return look(name)
}

func (e Exec) Run(ctx context.Context, name string, args ...string) (Result, error) {
	if err := allow(name, args); err != nil {
		return Result{}, err
	}
	path, err := look(name)
	if err != nil {
		return Result{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// Path comes from LookPath of an allowlisted name. Args are not a shell string.
	cmd := exec.CommandContext(cctx, path, args...) // #nosec G204 -- allowlisted executable, separate arguments
	cmd.Env = []string{
		"PATH=" + safePATH,
		"LANG=C",
		"LC_ALL=C",
	}
	cmd.Stdin = nil
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limited{buf: &stdout, n: outputLimit}
	cmd.Stderr = &limited{buf: &stderr, n: outputLimit}
	err = cmd.Run()
	res := Result{
		Stdout: security.SanitizeTerminal(stdout.String()),
		Stderr: security.SanitizeTerminal(stderr.String()),
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		res.ExitCode = ee.ExitCode()
		return res, &ExitError{Name: name, Code: res.ExitCode, Result: res}
	}
	if err != nil {
		return res, err
	}
	return res, nil
}

func validateName(name string) error {
	if name == "" || strings.Contains(name, "/") || strings.ContainsRune(name, 0) {
		return fmt.Errorf("program name is not allowlisted")
	}
	return nil
}

func look(name string) (string, error) {
	for _, dir := range strings.Split(safePATH, ":") {
		candidate := dir + "/" + name
		fi, err := os.Stat(candidate)
		if err != nil || fi.IsDir() {
			continue
		}
		if fi.Mode()&0o111 == 0 {
			continue
		}
		return candidate, nil
	}
	return "", fmt.Errorf("%s was not found in the fixed PATH", name)
}

func allow(name string, args []string) error {
	if err := validateName(name); err != nil {
		return err
	}
	switch name {
	case "sshd":
		return exact(args, []string{"-t"}, []string{"-T"})
	case "sysctl":
		if len(args) == 2 && args[0] == "-n" && keyPattern.MatchString(args[1]) {
			return nil
		}
		if len(args) == 2 && args[0] == "-p" && args[1] == "/etc/sysctl.d/99-hardenora.conf" {
			return nil
		}
		return fmt.Errorf("sysctl arguments are not allowlisted")
	case "systemctl":
		return allowSystemctl(args)
	case "apparmor_status", "getenforce", "sestatus", "systemd-detect-virt":
		return exact(args, []string{})
	case "timedatectl":
		return exact(args, []string{"show", "-p", "NTPSynchronized", "--value"}, []string{"show"})
	case "ufw":
		return exact(args, []string{"status"}, []string{"status", "verbose"})
	case "nft":
		return exact(args, []string{"list", "ruleset"})
	case "iptables", "ip6tables":
		return exact(args, []string{"-S"})
	case "php":
		return exact(args, []string{"-v"})
	case "docker", "podman":
		return exact(args, []string{"ps", "--format", "{{.ID}}\t{{.Names}}\t{{.Ports}}\t{{.Status}}"})
	case "fail2ban-client":
		return exact(args, []string{"status"})
	default:
		return fmt.Errorf("%s is not allowlisted", name)
	}
}

func allowSystemctl(args []string) error {
	if len(args) == 2 && (args[0] == "is-active" || args[0] == "is-enabled") && unitPattern.MatchString(args[1]) {
		return nil
	}
	if len(args) == 4 && args[0] == "show" && args[1] == "-p" && unitPattern.MatchString(args[3]) {
		switch args[2] {
		case "FragmentPath", "Id", "NoNewPrivileges", "ProtectSystem":
			return nil
		}
	}
	return fmt.Errorf("systemctl arguments are not allowlisted")
}

func exact(args []string, sets ...[]string) error {
	for _, set := range sets {
		if len(args) != len(set) {
			continue
		}
		ok := true
		for i := range set {
			if args[i] != set[i] {
				ok = false
				break
			}
		}
		if ok {
			return nil
		}
	}
	return fmt.Errorf("arguments are not allowlisted")
}

type limited struct {
	buf *bytes.Buffer
	n   int
}

func (l *limited) Write(p []byte) (int, error) {
	remain := l.n - l.buf.Len()
	if remain <= 0 {
		return len(p), nil
	}
	if len(p) > remain {
		_, _ = l.buf.Write(p[:remain])
		return len(p), nil
	}
	return l.buf.Write(p)
}

// Fake is an in-memory runner for tests.
type Fake struct {
	Paths map[string]string
	Out   map[string]Result
	Hook  func(name string, args []string) error
	Calls []string
}

func (f *Fake) LookPath(name string) (string, error) {
	if f.Paths == nil {
		return "", fmt.Errorf("%s was not found", name)
	}
	p, ok := f.Paths[name]
	if !ok {
		return "", fmt.Errorf("%s was not found", name)
	}
	return p, nil
}

func (f *Fake) Run(_ context.Context, name string, args ...string) (Result, error) {
	key := name + " " + strings.Join(args, " ")
	f.Calls = append(f.Calls, key)
	if f.Hook != nil {
		if err := f.Hook(name, args); err != nil {
			return Result{}, err
		}
	}
	if f.Out == nil {
		return Result{}, fmt.Errorf("%s was not stubbed", key)
	}
	res, ok := f.Out[key]
	if !ok {
		return Result{}, fmt.Errorf("%s was not stubbed", key)
	}
	if res.ExitCode != 0 {
		return res, &ExitError{Name: name, Code: res.ExitCode, Result: res}
	}
	return res, nil
}
