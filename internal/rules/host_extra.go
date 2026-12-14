package rules

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"

	"hardenora/internal/finding"
	"hardenora/internal/hostview"
	"hardenora/internal/platform"
)

func hostExtraRules() []Rule {
	return []Rule{
		fsSticky(), fsWorld(), fsSUID(), bootInit(), bootLoader(),
		pkgManager(), pkgTrust(), pkgFreshness(), macState(),
		logJournal(), logPerms(), logAuditd(), logRotate(), svcLegacy(), svcExposure(), svcFail2ban(),
		cryptoKeys(), cryptoCerts(), intAide(), bakEvidence(),
	}
}

func fsSticky() Rule {
	m := Meta{ID: "FS-001", Title: "Sticky bit on temporary directories", Category: "filesystem",
		Severity: finding.High, ChangeRisk: finding.RiskModerate,
		Rationale:  "Without the sticky bit, local users can replace each other's files in a shared temporary directory.",
		Impact:     "Modes are not changed automatically.",
		References: []finding.Reference{ref("chmod", "https://man7.org/linux/man-pages/man1/chmod.1.html")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		var missing []string
		seen := 0
		for _, p := range []string{"/tmp", "/var/tmp"} {
			info, err := v.Lstat(p)
			if err != nil {
				continue
			}
			seen++
			if !info.IsDir || info.Mode&os.ModeSticky == 0 {
				missing = append(missing, p)
			}
		}
		if seen == 0 {
			return skeleton(m, finding.StatusUnknown)
		}
		if len(missing) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "sticky bit is set"}}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(missing, ",")}}
		f.ManualSteps = "Set the sticky bit on that directory only."
		return f
	}}
}

func fsWorld() Rule {
	m := Meta{ID: "FS-002", Title: "World-writable files directly under /etc", Category: "filesystem",
		Severity: finding.High, ChangeRisk: finding.RiskModerate,
		Rationale:  "A world-writable file in /etc can change service configuration.",
		Impact:     "No recursive chmod is performed.",
		References: []finding.Reference{ref("FHS", "https://refspecs.linuxfoundation.org/FHS_3.0/fhs/index.html")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		entries, err := v.ReadDir("/etc")
		if err != nil {
			return skeleton(m, finding.StatusUnknown)
		}
		var bad []string
		for _, e := range entries {
			if e.Dir || e.Mode.Perm()&0o002 == 0 {
				continue
			}
			bad = append(bad, e.Name)
			if len(bad) >= 20 {
				break
			}
		}
		if len(bad) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "no world-writable files in the first level of /etc", Detail: "not a full filesystem walk"}}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(bad, ",")}}
		return f
	}}
}

func fsSUID() Rule {
	m := Meta{ID: "FS-003", Title: "Bounded SUID and SGID inventory", Category: "filesystem",
		Severity: finding.Medium, ChangeRisk: finding.RiskHigh,
		Rationale:  "Unexpected SUID binaries are a privilege-escalation path. Removing one can also break administration.",
		Impact:     "No binary is deleted and no mode is cleared.",
		References: []finding.Reference{ref("capabilities", "https://man7.org/linux/man-pages/man7/capabilities.7.html")}}
	known := map[string]struct{}{
		"sudo": {}, "passwd": {}, "mount": {}, "umount": {}, "su": {}, "ping": {}, "ping6": {},
		"newgrp": {}, "chsh": {}, "chfn": {}, "gpasswd": {}, "fusermount": {}, "fusermount3": {},
		"ssh-keysign": {}, "pkexec": {}, "crontab": {}, "at": {}, "unix_chkpwd": {},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		var unexpected, writable []string
		scanned := 0
		bounded := false
		for _, dir := range []string{"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"} {
			entries, err := v.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if e.Dir {
					continue
				}
				scanned++
				if scanned > 8000 {
					bounded = true
					break
				}
				if e.Mode&os.ModeSetuid == 0 && e.Mode&os.ModeSetgid == 0 {
					continue
				}
				if e.Mode.Perm()&0o002 != 0 {
					writable = append(writable, dir+"/"+e.Name)
				}
				if _, ok := known[e.Name]; !ok {
					unexpected = append(unexpected, e.Name)
				}
			}
		}
		if scanned == 0 {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "standard binary directories were not readable"}}
			return f
		}
		detail := fmt.Sprintf("scanned %d files; not a full disk walk", scanned)
		if len(writable) > 0 {
			f := skeleton(m, finding.StatusFail)
			f.Severity = finding.Critical
			f.Evidence = []finding.Evidence{{Observed: "world-writable SUID/SGID " + strings.Join(writable, ","), Detail: detail}}
			f.ManualSteps = "Investigate before removing any bit."
			return f
		}
		if bounded {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: detail + "; scan stopped at the file bound"}}
			return f
		}
		if len(unexpected) > 0 {
			if len(unexpected) > 15 {
				unexpected = append(unexpected[:15], "...")
			}
			f := skeleton(m, finding.StatusWarning)
			f.Evidence = []finding.Evidence{{Observed: "SUID/SGID outside the small baseline: " + strings.Join(unexpected, ","), Detail: detail}}
			f.ManualSteps = "Compare with the distribution manifest. Do not chmod recursively."
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: "no world-writable SUID/SGID in the bounded scan", Detail: detail}}
		return f
	}}
}

func bootInit() Rule {
	m := Meta{ID: "BOOT-001", Title: "Init system", Category: "boot", Severity: finding.Info, ChangeRisk: finding.RiskLow,
		Rationale: "Service and recovery actions depend on the real init system.", Impact: "Init is not changed.",
		References: []finding.Reference{ref("systemd", "https://www.freedesktop.org/software/systemd/man/latest/systemd.html")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		if v.Snap.ServiceManager == "" || v.Snap.ServiceManager == "unknown" {
			return skeleton(m, finding.StatusUnknown)
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: v.Snap.ServiceManager}}
		return f
	}}
}

func bootLoader() Rule {
	m := Meta{ID: "BOOT-002", Title: "Bootloader configuration exposure", Category: "boot",
		Severity: finding.Medium, ChangeRisk: finding.RiskDisruptive,
		Rationale:  "A world-writable bootloader configuration can change the next boot.",
		Impact:     "The bootloader is not edited.",
		References: []finding.Reference{ref("GRUB", "https://www.gnu.org/software/grub/manual/grub/html_node/index.html")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		var bad []string
		seen := 0
		for _, p := range []string{"/boot/grub/grub.cfg", "/boot/grub2/grub.cfg"} {
			info, err := v.Lstat(p)
			if err != nil {
				continue
			}
			seen++
			if info.Mode.Perm()&0o002 != 0 {
				bad = append(bad, p)
			}
		}
		if seen == 0 {
			f := skeleton(m, finding.StatusNotApplicable)
			f.Evidence = []finding.Evidence{{Detail: "no checked bootloader file is present"}}
			return f
		}
		if len(bad) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "checked bootloader files are not world-writable"}}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(bad, ",")}}
		return f
	}}
}

func pkgManager() Rule {
	m := Meta{ID: "PKG-001", Title: "Package manager detection", Category: "packages",
		Severity: finding.Info, ChangeRisk: finding.RiskLow,
		Rationale:  "Repository checks are family-specific. Detection does not mean updates were installed.",
		Impact:     "Packages are not installed, removed, or upgraded.",
		References: []finding.Reference{ref("Debian package management", "https://www.debian.org/doc/manuals/debian-reference/ch02.en.html")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		if v.Snap.PackageManager == "" || v.Snap.PackageManager == "unknown" {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Observed: "no supported package manager was found"}}
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: v.Snap.PackageManager}}
		return f
	}}
}

func pkgTrust() Rule {
	m := Meta{ID: "PKG-002", Title: "Repository signature bypass", Category: "packages",
		Severity: finding.Critical, ChangeRisk: finding.RiskHigh,
		Rationale:  "trusted=yes or gpgcheck=0 accepts packages without a normal signature check.",
		Impact:     "Repository files are not modified.",
		References: []finding.Reference{ref("sources.list", "https://manpages.debian.org/sources.list")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		var files []string
		for _, dir := range []string{"/etc/apt/sources.list.d", "/etc/yum.repos.d", "/etc/zypp/repos.d"} {
			entries, err := v.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if !e.Dir && !strings.Contains(e.Name, "/") {
					files = append(files, dir+"/"+e.Name)
				}
			}
		}
		if info, err := v.Lstat("/etc/apt/sources.list"); err == nil && !info.IsDir {
			files = append(files, "/etc/apt/sources.list")
		}
		if len(files) == 0 {
			f := skeleton(m, finding.StatusNotApplicable)
			f.Evidence = []finding.Evidence{{Detail: "no known repository file was found"}}
			return f
		}
		var bad []string
		for _, path := range files {
			b, err := v.Read(path)
			if err != nil {
				continue
			}
			low := strings.ToLower(string(b))
			if strings.Contains(low, "trusted=yes") || strings.Contains(low, "allow-insecure=yes") || strings.Contains(low, "gpgcheck=0") {
				bad = append(bad, path)
			}
		}
		if len(bad) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "no signature bypass marker in readable repository files", Detail: "offline audit cannot prove current metadata signatures"}}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(bad, ",")}}
		f.ManualSteps = "Remove the bypass. Do not disable signature checks to work around a network limit."
		return f
	}}
}

func pkgFreshness() Rule {
	m := Meta{ID: "PKG-003", Title: "Security update freshness", Category: "packages",
		Severity: finding.Medium, ChangeRisk: finding.RiskIrreversible,
		Rationale:  "Without a fresh signed metadata cache, missing patches cannot be proven or denied.",
		Impact:     "Audit does not refresh repositories or upgrade packages.",
		References: []finding.Reference{ref("Ubuntu security notices", "https://ubuntu.com/security/notices")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		f := skeleton(m, finding.StatusUnknown)
		f.Evidence = []finding.Evidence{{
			Observed: "offline audit does not refresh repository metadata",
			Detail:   "stale or missing metadata is Unknown, not Pass",
		}}
		if v.Snap.Lifecycle == "eol" {
			f.Status = finding.StatusFail
			f.Evidence[0].Detail = "EOL release; vendor security updates are not expected"
		}
		return f
	}}
}

func macState() Rule {
	m := Meta{ID: "MAC-001", Title: "Mandatory access control state", Category: "mac",
		Severity: finding.Medium, ChangeRisk: finding.RiskDisruptive,
		Rationale: "AppArmor or SELinux confines services. Forcing enforcing without a workload test can take a server offline.",
		Impact:    "MAC mode is not changed.",
		References: []finding.Reference{
			ref("AppArmor", "https://documentation.ubuntu.com/server/how-to/security/apparmor/"),
			ref("SELinux", "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/using_selinux/"),
		}}
	return fnRule{meta: m, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		switch v.Snap.MAC {
		case "apparmor":
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "AppArmor kernel flag is enabled", Detail: "individual profile confinement is not fully enumerated"}}
			return f
		case "selinux":
			mode := "enabled"
			if v.HasTool("getenforce") {
				if res, err := v.Command(ctx, "getenforce"); err == nil {
					mode = strings.TrimSpace(res.Stdout)
				}
			}
			if strings.EqualFold(mode, "Permissive") {
				f := skeleton(m, finding.StatusWarning)
				f.Evidence = []finding.Evidence{{Observed: "SELinux permissive"}}
				f.ManualSteps = "Do not switch to enforcing until denials are reviewed."
				return f
			}
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "SELinux " + mode}}
			return f
		case "selinux-disabled":
			f := skeleton(m, finding.StatusWarning)
			f.Evidence = []finding.Evidence{{Observed: "SELinux disabled"}}
			f.ManualSteps = "Do not enable enforcing automatically."
			return f
		default:
			if v.Snap.Family == platform.FamilyDebian {
				f := skeleton(m, finding.StatusWarning)
				f.Evidence = []finding.Evidence{{Observed: "AppArmor was not detected"}}
				return f
			}
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Observed: "no MAC framework detected"}}
			return f
		}
	}}
}

func logJournal() Rule {
	m := Meta{ID: "LOG-001", Title: "Journal persistence", Category: "logging",
		Severity: finding.Low, ChangeRisk: finding.RiskModerate,
		Rationale:  "A volatile journal disappears at reboot.",
		Impact:     "journald is not reconfigured automatically because persistence can fill the disk.",
		References: []finding.Reference{ref("journald.conf", "https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		b, err := v.Read("/etc/systemd/journald.conf")
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "journald.conf is not readable"}}
			return f
		}
		storage := strings.ToLower(KeyValue(string(b))["storage"])
		switch storage {
		case "persistent":
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "Storage=persistent"}}
			return f
		case "volatile":
			f := skeleton(m, finding.StatusWarning)
			f.Evidence = []finding.Evidence{{Observed: "Storage=volatile"}}
			f.ManualSteps = "Enable persistence only after checking free space."
			return f
		default:
			f := skeleton(m, finding.StatusWarning)
			f.Evidence = []finding.Evidence{{Observed: "Storage is unset or auto"}}
			return f
		}
	}}
}

func logPerms() Rule {
	m := Meta{ID: "LOG-002", Title: "Log directory permissions", Category: "logging",
		Severity: finding.Medium, ChangeRisk: finding.RiskModerate,
		Rationale:  "A world-writable log directory lets a local user forge or delete logs.",
		Impact:     "Logs are not deleted or chmodded.",
		References: []finding.Reference{ref("rsyslogd", "https://man7.org/linux/man-pages/man8/rsyslogd.8.html")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		info, err := v.Lstat("/var/log")
		if err != nil {
			return skeleton(m, finding.StatusUnknown)
		}
		if info.Mode.Perm()&0o002 != 0 && info.Mode&os.ModeSticky == 0 {
			f := skeleton(m, finding.StatusFail)
			f.Evidence = []finding.Evidence{{Observed: "/var/log is world-writable without the sticky bit"}}
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: "/var/log is not an unrestricted world-writable directory"}}
		return f
	}}
}

func logAuditd() Rule {
	m := Meta{ID: "LOG-003", Title: "auditd presence", Category: "logging",
		Severity: finding.Low, ChangeRisk: finding.RiskModerate,
		Rationale:  "auditd records security-relevant syscalls. Making audit immutable is a separate decision.",
		Impact:     "auditd is not installed and rules are not made immutable.",
		References: []finding.Reference{ref("auditd", "https://man7.org/linux/man-pages/man8/auditd.8.html")}}
	return fnRule{meta: m, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		if !v.HasTool("systemctl") {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "systemctl is unavailable"}}
			return f
		}
		res, err := v.Command(ctx, "systemctl", "is-active", "auditd")
		if err == nil && strings.TrimSpace(res.Stdout) == "active" {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "auditd is active"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: "auditd is not active"}}
		f.ManualSteps = "Install and enable auditd only as a separate reviewed change."
		return f
	}}
}

func svcLegacy() Rule {
	m := Meta{ID: "SVC-001", Title: "Legacy insecure services", Category: "services",
		Severity: finding.High, ChangeRisk: finding.RiskHigh,
		Rationale:  "Telnet, FTP, and the r-commands are not suitable remote-access services.",
		Impact:     "Services are flagged only. They are not stopped.",
		References: []finding.Reference{ref("Ubuntu security", "https://documentation.ubuntu.com/security/")}}
	units := []string{"telnet.socket", "vsftpd", "proftpd", "pure-ftpd", "rsh.socket", "rlogin.socket", "rexec.socket", "snmpd"}
	return fnRule{meta: m, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		if !v.HasTool("systemctl") {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "service manager query is unavailable"}}
			return f
		}
		var active []string
		for _, unit := range units {
			res, err := v.Command(ctx, "systemctl", "is-active", unit)
			if err == nil && strings.TrimSpace(res.Stdout) == "active" {
				active = append(active, unit)
			}
		}
		if len(active) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "checked legacy units are not active"}}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(active, ",")}}
		f.ManualSteps = "Disable the service in a maintenance window after confirming it is unused."
		return f
	}}
}

func svcExposure() Rule {
	m := Meta{ID: "SVC-002", Title: "Clear-text listener ports", Category: "services",
		Severity: finding.High, ChangeRisk: finding.RiskHigh,
		Rationale:  "Listeners on telnet, FTP, or the r-command ports are exposed even when the unit name is unfamiliar.",
		Impact:     "Ports are not closed.",
		References: []finding.Reference{ref("proc net", "https://man7.org/linux/man-pages/man5/proc.5.html")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		listeners, ok := readListeners(v)
		if !ok {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "TCP listener table is not readable"}}
			return f
		}
		badPorts := map[int]string{21: "ftp", 23: "telnet", 512: "exec", 513: "login", 514: "shell"}
		var hits []string
		for _, l := range listeners {
			if name, ok := badPorts[l.Port]; ok && !isLoopback(l.Address) {
				hits = append(hits, fmt.Sprintf("%s/%d", name, l.Port))
			}
		}
		if len(hits) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "those ports are not listening beyond loopback"}}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(hits, ",")}}
		return f
	}}
}

func cryptoKeys() Rule {
	m := Meta{ID: "CRYPTO-001", Title: "Private key file permissions", Category: "crypto",
		Severity: finding.High, ChangeRisk: finding.RiskModerate,
		Rationale:  "A world-readable private key exposes the identity it protects.",
		Impact:     "Keys are not printed, moved, or rewritten.",
		References: []finding.Reference{ref("OpenSSH file permissions", "https://man.openbsd.org/sshd")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		var bad []string
		checked := 0
		for _, dir := range []string{"/etc/ssl/private", "/etc/ssh"} {
			entries, err := v.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				name := strings.ToLower(e.Name)
				if e.Dir || !(strings.Contains(name, "key") || strings.HasSuffix(name, ".pem")) {
					continue
				}
				if strings.Contains(name, ".pub") || strings.Contains(name, "public") {
					continue
				}
				checked++
				if e.Mode.Perm()&0o044 != 0 {
					bad = append(bad, dir+"/"+e.Name)
				}
			}
		}
		if checked == 0 {
			f := skeleton(m, finding.StatusNotApplicable)
			f.Evidence = []finding.Evidence{{Detail: "no candidate private-key filenames were visible"}}
			return f
		}
		if len(bad) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "candidate private keys are not group or world readable"}}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(bad, ",")}}
		f.ManualSteps = "Restrict the mode. Do not print the key."
		return f
	}}
}

func cryptoCerts() Rule {
	m := Meta{ID: "CRYPTO-002", Title: "Configured TLS certificate expiry", Category: "crypto",
		Severity: finding.Medium, ChangeRisk: finding.RiskModerate,
		Rationale:  "An expired certificate breaks HTTPS. Renewal is not performed by Hardenora.",
		Impact:     "Certificates and CA stores are not modified.",
		References: []finding.Reference{ref("X.509", "https://datatracker.ietf.org/doc/html/rfc5280")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		paths := certPaths(v)
		if len(paths) == 0 {
			f := skeleton(m, finding.StatusNotApplicable)
			f.Evidence = []finding.Evidence{{Detail: "no certificate path was found in the nginx configuration"}}
			return f
		}
		var expired, soon []string
		parsed := 0
		for _, p := range paths {
			b, err := v.Read(p)
			if err != nil {
				continue
			}
			cert, err := parseFirstCert(b)
			if err != nil {
				continue
			}
			parsed++
			if v.Now.IsZero() {
				continue
			}
			if !cert.NotAfter.After(v.Now) {
				expired = append(expired, p)
			} else if cert.NotAfter.Before(v.Now.Add(30 * 24 * time.Hour)) {
				soon = append(soon, p)
			}
		}
		if parsed == 0 {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "certificate files could not be parsed"}}
			return f
		}
		if len(expired) > 0 {
			f := skeleton(m, finding.StatusFail)
			f.Evidence = []finding.Evidence{{Observed: "expired: " + strings.Join(expired, ",")}}
			f.ManualSteps = "Renew the certificate with the existing process. Hardenora does not run ACME."
			return f
		}
		if len(soon) > 0 {
			f := skeleton(m, finding.StatusWarning)
			f.Evidence = []finding.Evidence{{Observed: "expires within 30 days: " + strings.Join(soon, ",")}}
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("%d certificates are not expired", parsed)}}
		return f
	}}
}

func parseFirstCert(pemBytes []byte) (*x509.Certificate, error) {
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, fmt.Errorf("no certificate")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		return x509.ParseCertificate(block.Bytes)
	}
}

func certPaths(v hostview.View) []string {
	var paths []string
	seen := map[string]struct{}{}
	for _, file := range nginxFiles(v) {
		b, err := v.Read(file)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			t := strings.TrimSpace(line)
			if !strings.Contains(t, "ssl_certificate ") || strings.Contains(t, "ssl_certificate_key") {
				continue
			}
			fields := strings.Fields(strings.TrimSuffix(t, ";"))
			if len(fields) < 2 || !strings.HasPrefix(fields[len(fields)-1], "/") {
				continue
			}
			p := fields[len(fields)-1]
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			paths = append(paths, p)
			if len(paths) >= 20 {
				return paths
			}
		}
	}
	return paths
}

func nginxFiles(v hostview.View) []string {
	var files []string
	if _, err := v.Lstat("/etc/nginx/nginx.conf"); err == nil {
		files = append(files, "/etc/nginx/nginx.conf")
	}
	for _, dir := range []string{"/etc/nginx/conf.d", "/etc/nginx/sites-enabled"} {
		entries, err := v.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.Dir || strings.Contains(e.Name, "/") {
				continue
			}
			files = append(files, dir+"/"+e.Name)
			if len(files) >= 40 {
				return files
			}
		}
	}
	return files
}

func intAide() Rule {
	m := Meta{ID: "INT-001", Title: "File integrity tool", Category: "integrity",
		Severity: finding.Info, ChangeRisk: finding.RiskLow,
		Rationale:  "AIDE or a package verifier can detect unexpected file changes. Absence is informational.",
		Impact:     "No baseline is created and no file is quarantined.",
		References: []finding.Reference{ref("AIDE", "https://aide.github.io/")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		if _, err := v.Lstat("/usr/bin/aide"); err == nil {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "aide binary is present", Detail: "presence is not a current baseline"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Severity = finding.Info
		f.Evidence = []finding.Evidence{{Observed: "aide was not found"}}
		f.ManualSteps = "Add an integrity tool only as a separate reviewed change."
		return f
	}}
}

func bakEvidence() Rule {
	m := Meta{ID: "BAK-001", Title: "Backup evidence", Category: "backups",
		Severity: finding.Medium, ChangeRisk: finding.RiskLow,
		Rationale:  "A host without a visible backup tool or timer has no local evidence that data can be restored.",
		Impact:     "Application data is not backed up or restored by Hardenora.",
		References: []finding.Reference{ref("backup planning", "https://documentation.ubuntu.com/server/how-to/backups/backups/")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		var found []string
		for _, p := range []string{"/usr/bin/restic", "/usr/bin/borg", "/usr/sbin/borg", "/usr/bin/duplicity", "/etc/cron.daily/backup", "/etc/hardenora"} {
			if _, err := v.Lstat(p); err == nil {
				found = append(found, p)
			}
		}
		if len(found) == 0 {
			f := skeleton(m, finding.StatusWarning)
			f.Evidence = []finding.Evidence{{Observed: "no checked backup tool or path was found", Detail: "this is not proof that an external backup is absent"}}
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: "found " + strings.Join(found, ","), Detail: "presence is not a successful restore test"}}
		return f
	}}
}

func logRotate() Rule {
	m := Meta{ID: "LOG-004", Title: "Log rotation configuration", Category: "logging",
		Severity: finding.Low, ChangeRisk: finding.RiskModerate,
		Rationale:  "Without rotation, logs can fill the disk or be deleted by hand.",
		Impact:     "Log files are not deleted, truncated, or rotated by Hardenora.",
		References: []finding.Reference{ref("logrotate", "https://man7.org/linux/man-pages/man8/logrotate.8.html")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		if _, err := v.Lstat("/etc/logrotate.conf"); err == nil {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "/etc/logrotate.conf is present", Detail: "presence is not proof that rotation succeeds"}}
			return f
		}
		if _, err := v.Lstat("/etc/logrotate.d"); err == nil {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "/etc/logrotate.d is present"}}
			return f
		}
		if _, err := v.Lstat("/var/log"); err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "neither logrotate nor /var/log was visible"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: "/var/log exists and logrotate configuration was not found"}}
		f.ManualSteps = "Add rotation without deleting existing logs."
		return f
	}}
}

func svcFail2ban() Rule {
	m := Meta{ID: "SVC-003", Title: "Fail2ban presence", Category: "services",
		Severity: finding.Low, ChangeRisk: finding.RiskHigh,
		Rationale:   "A repeated-login defense can reduce guessing. Installing or banning from this tool can lock out the administrator.",
		Impact:      "Fail2ban is not installed, enabled, or asked to ban any address.",
		Remediation: "manual",
		References:  []finding.Reference{ref("Fail2ban", "https://github.com/fail2ban/fail2ban")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		if v.HasTool("fail2ban-client") {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "fail2ban-client is installed", Detail: "jails were not queried or changed"}}
			return f
		}
		if !sshPresent(v) {
			f := skeleton(m, finding.StatusNotApplicable)
			f.Evidence = []finding.Evidence{{Detail: "OpenSSH was not detected and fail2ban is not installed"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: "fail2ban-client is not installed"}}
		f.ManualSteps = "Install and allowlist the administrator only as a separate change. Hardenora will not ban addresses."
		return f
	}}
}
