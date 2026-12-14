// Package inventory collects a read-only snapshot of the local host.
package inventory

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"runtime"
	"strings"

	"hardenora/internal/adapters/fsys"
	"hardenora/internal/adapters/runner"
	"hardenora/internal/platform"
)

// Snapshot is the discovered host. Hostname is for the local display;
// reports use Fingerprint instead of the raw value.
type Snapshot struct {
	Hostname         string             `json:"hostname,omitempty"`
	Fingerprint      string             `json:"fingerprint"`
	OS               platform.OSRelease `json:"os"`
	Family           platform.Family    `json:"family"`
	Support          string             `json:"support"`
	ApplyPolicy      string             `json:"apply_policy"`
	Lifecycle        string             `json:"lifecycle"`
	SupportReason    string             `json:"support_reason"`
	Kernel           string             `json:"kernel,omitempty"`
	Arch             string             `json:"arch"`
	Init             string             `json:"init,omitempty"`
	Virtualization   string             `json:"virtualization,omitempty"`
	Container        string             `json:"container,omitempty"`
	Cloud            string             `json:"cloud,omitempty"`
	PackageManager   string             `json:"package_manager,omitempty"`
	ServiceManager   string             `json:"service_manager,omitempty"`
	FirewallBackends []string           `json:"firewall_backends,omitempty"`
	MAC              string             `json:"mac,omitempty"`
	Privileged       bool               `json:"privileged"`
	EUID             int                `json:"euid"`
	PendingReboot    bool               `json:"pending_reboot"`
	Interfaces       []string           `json:"interfaces,omitempty"`
	Capabilities     map[string]bool    `json:"capabilities,omitempty"`
	Warnings         []string           `json:"warnings,omitempty"`
}

// Collect reads identity and capability data. It does not change the host.
func Collect(ctx context.Context, fs fsys.FS, run runner.Runner, euid int) (Snapshot, error) {
	if fs == nil {
		fs = fsys.RootFS{Root: "/"}
	}
	snap := Snapshot{
		Arch:         runtime.GOARCH,
		EUID:         euid,
		Privileged:   euid == 0,
		Capabilities: map[string]bool{},
	}
	if h, err := os.Hostname(); err == nil {
		snap.Hostname = h
	}
	data, err := fs.ReadFile("/etc/os-release")
	if err != nil {
		snap.Warnings = append(snap.Warnings, "os-release is not readable")
		snap.Family = platform.FamilyUnknown
		snap.Support = platform.SupportUnsupported
		snap.ApplyPolicy = platform.ApplyDenied
		snap.SupportReason = "operating system identity is unavailable"
	} else {
		rel, perr := platform.ParseOSRelease(data)
		if perr != nil {
			snap.Warnings = append(snap.Warnings, "os-release could not be parsed")
		}
		snap.OS = rel
		class := platform.Classify(rel.ID, rel.IDLike, rel.VersionID)
		snap.Family = class.Family
		snap.Support = class.Support
		snap.ApplyPolicy = class.Apply
		snap.Lifecycle = class.Lifecycle
		snap.SupportReason = class.Reason
	}
	if b, err := fs.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		snap.Kernel = strings.TrimSpace(string(b))
	}
	if b, err := fs.ReadFile("/proc/1/comm"); err == nil {
		snap.Init = strings.TrimSpace(string(b))
	}
	snap.ServiceManager = serviceManager(snap.Init, fs)
	snap.PackageManager = packageManager(fs)
	snap.Container = containerOf(fs)
	snap.Virtualization = virtOf(ctx, fs, run)
	snap.Cloud = cloudOf(fs)
	snap.FirewallBackends = firewalls(run)
	snap.MAC = macOf(ctx, fs, run)
	if _, err := fs.Lstat("/var/run/reboot-required"); err == nil {
		snap.PendingReboot = true
	}
	snap.Interfaces = interfaces(fs)
	snap.Capabilities = capabilities(run, fs)
	snap.Fingerprint = fingerprint(fs, snap)
	return snap, nil
}

func serviceManager(init string, fs fsys.FS) string {
	switch init {
	case "systemd":
		return "systemd"
	case "openrc":
		return "openrc"
	}
	if _, err := fs.Lstat("/run/systemd/system"); err == nil {
		return "systemd"
	}
	if _, err := fs.Lstat("/sbin/openrc"); err == nil {
		return "openrc"
	}
	if init == "" {
		return "unknown"
	}
	return init
}

func packageManager(fs fsys.FS) string {
	switch {
	case exists(fs, "/usr/bin/apt-get") || exists(fs, "/bin/apt-get"):
		return "apt"
	case exists(fs, "/usr/bin/dnf"):
		return "dnf"
	case exists(fs, "/usr/bin/yum"):
		return "yum"
	case exists(fs, "/usr/bin/zypper"):
		return "zypper"
	case exists(fs, "/sbin/apk") || exists(fs, "/usr/bin/apk"):
		return "apk"
	case exists(fs, "/usr/bin/pacman"):
		return "pacman"
	case exists(fs, "/usr/bin/emerge"):
		return "portage"
	case exists(fs, "/usr/bin/xbps-install"):
		return "xbps"
	case exists(fs, "/etc/nix/nix.conf") || exists(fs, "/nix/var"):
		return "nix"
	default:
		return "unknown"
	}
}

func exists(fs fsys.FS, path string) bool {
	_, err := fs.Lstat(path)
	return err == nil
}

func containerOf(fs fsys.FS) string {
	if exists(fs, "/.dockerenv") {
		return "docker"
	}
	if exists(fs, "/run/.containerenv") {
		return "podman"
	}
	b, err := fs.ReadFile("/proc/1/cgroup")
	if err != nil {
		return ""
	}
	text := string(b)
	switch {
	case strings.Contains(text, "docker"):
		return "docker"
	case strings.Contains(text, "containerd"):
		return "containerd"
	case strings.Contains(text, "lxc"):
		return "lxc"
	case strings.Contains(text, "kubepods"):
		return "kubernetes"
	default:
		return ""
	}
}

func virtOf(ctx context.Context, fs fsys.FS, run runner.Runner) string {
	if run != nil {
		if _, err := run.LookPath("systemd-detect-virt"); err == nil {
			res, err := run.Run(ctx, "systemd-detect-virt")
			if err == nil {
				v := strings.TrimSpace(res.Stdout)
				if v != "" && v != "none" {
					return v
				}
			}
		}
	}
	b, err := fs.ReadFile("/sys/class/dmi/id/product_name")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func cloudOf(fs fsys.FS) string {
	vendor := readTrim(fs, "/sys/class/dmi/id/sys_vendor")
	product := readTrim(fs, "/sys/class/dmi/id/product_name")
	blob := strings.ToLower(vendor + " " + product)
	switch {
	case strings.Contains(blob, "amazon"):
		return "aws"
	case strings.Contains(blob, "google"):
		return "gcp"
	case strings.Contains(blob, "microsoft"):
		return "azure"
	case strings.Contains(blob, "openstack"):
		return "openstack"
	case exists(fs, "/etc/cloud/cloud.cfg"):
		return "cloud-init"
	default:
		return ""
	}
}

func firewalls(run runner.Runner) []string {
	if run == nil {
		return nil
	}
	var out []string
	for _, name := range []string{"ufw", "nft", "iptables", "firewall-cmd"} {
		if _, err := run.LookPath(name); err == nil {
			switch name {
			case "firewall-cmd":
				out = append(out, "firewalld")
			case "nft":
				out = append(out, "nftables")
			default:
				out = append(out, name)
			}
		}
	}
	return out
}

func macOf(ctx context.Context, fs fsys.FS, run runner.Runner) string {
	if b, err := fs.ReadFile("/sys/module/apparmor/parameters/enabled"); err == nil && strings.TrimSpace(string(b)) == "Y" {
		return "apparmor"
	}
	if run != nil {
		if _, err := run.LookPath("getenforce"); err == nil {
			res, err := run.Run(ctx, "getenforce")
			if err == nil {
				v := strings.TrimSpace(res.Stdout)
				if v != "" && !strings.EqualFold(v, "Disabled") {
					return "selinux"
				}
				if strings.EqualFold(v, "Disabled") {
					return "selinux-disabled"
				}
			}
		}
	}
	return "none-detected"
}

func interfaces(fs fsys.FS) []string {
	entries, err := fs.ReadDir("/sys/class/net")
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.Name == "" || strings.Contains(e.Name, "/") {
			continue
		}
		names = append(names, e.Name)
	}
	return names
}

func capabilities(run runner.Runner, fs fsys.FS) map[string]bool {
	caps := map[string]bool{}
	if run == nil {
		return caps
	}
	for _, name := range []string{"sshd", "sysctl", "systemctl", "nginx", "php", "docker", "podman", "ufw", "nft", "apparmor_status", "fail2ban-client"} {
		if _, err := run.LookPath(name); err == nil {
			caps[name] = true
		}
	}
	if exists(fs, "/etc/nginx/nginx.conf") {
		caps["nginx_config"] = true
	}
	if exists(fs, "/var/run/docker.sock") || exists(fs, "/run/docker.sock") {
		caps["docker_socket"] = true
	}
	return caps
}

func fingerprint(fs fsys.FS, snap Snapshot) string {
	h := sha256.New()
	_, _ = h.Write([]byte(snap.OS.ID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(snap.OS.VersionID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(snap.Arch))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(snap.Kernel))
	if b, err := fs.ReadFile("/etc/machine-id"); err == nil {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(strings.TrimSpace(string(b))))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func readTrim(fs fsys.FS, path string) string {
	b, err := fs.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// FirstLine returns the first non-empty line. Useful for small proc files.
func FirstLine(b []byte) string {
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	if sc.Scan() {
		return strings.TrimSpace(sc.Text())
	}
	return ""
}
