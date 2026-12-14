package rules

import (
	"context"
	"fmt"
	"strings"

	"hardenora/internal/finding"
	"hardenora/internal/hostview"
)

func accessRules() []Rule {
	return []Rule{
		sshRoot(), sshPassword(), sshConfigPerms(), sshHostKeys(), sshMaxAuth(),
		sshX11(), sshEffective(), sshSocket(), sshKex(),
		fwBackend(), fwPolicy(), fwDocker(), fwIPv6(),
		netDBListeners(), netForward(), netRPFilter(), netDNS(), netIPv6(),
	}
}

func sshPresent(v hostview.View) bool {
	if v.HasTool("sshd") {
		return true
	}
	if _, err := v.Lstat("/etc/ssh/sshd_config"); err == nil {
		return true
	}
	return false
}

func sshRoot() Rule {
	m := Meta{
		ID: "SSH-001", Title: "Direct root SSH login", Category: "ssh",
		Severity: finding.High, ChangeRisk: finding.RiskHigh,
		Rationale:   "Direct root login removes a separate administrative account and makes accidental lockout more likely.",
		Impact:      "Not applied. Disabling root login requires a tested alternate administrator and an independent connection.",
		Remediation: "guarded",
		References:  []finding.Reference{ref("PermitRootLogin", "https://man.openbsd.org/sshd_config")},
	}
	return fnRule{meta: m, applies: sshApplies, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		val, source, f := sshValue(ctx, v, m, "permitrootlogin")
		if f.Status != "" {
			return f
		}
		switch strings.ToLower(val) {
		case "no":
			out := skeleton(m, finding.StatusPass)
			out.Evidence = []finding.Evidence{{Observed: "PermitRootLogin no", Detail: source}}
			return out
		case "yes":
			out := skeleton(m, finding.StatusFail)
			out.Evidence = []finding.Evidence{{Observed: "PermitRootLogin yes", Expected: "no, after an alternate admin is proven", Detail: source}}
			out.ManualSteps = sshGuardText
			return out
		default:
			out := skeleton(m, finding.StatusWarning)
			out.Evidence = []finding.Evidence{{Observed: "PermitRootLogin " + val, Expected: "no after review", Detail: source}}
			out.ManualSteps = sshGuardText
			return out
		}
	}}
}

func sshPassword() Rule {
	m := Meta{
		ID: "SSH-002", Title: "SSH password authentication", Category: "ssh",
		Severity: finding.High, ChangeRisk: finding.RiskHigh,
		Rationale:   "Password authentication is exposed to guessing. Disabling it without a proven key login locks the operator out.",
		Impact:      "Not applied.",
		Remediation: "guarded",
		References:  []finding.Reference{ref("PasswordAuthentication", "https://man.openbsd.org/sshd_config")},
	}
	return fnRule{meta: m, applies: sshApplies, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		val, source, f := sshValue(ctx, v, m, "passwordauthentication")
		if f.Status != "" {
			return f
		}
		if strings.EqualFold(val, "no") {
			out := skeleton(m, finding.StatusPass)
			out.Evidence = []finding.Evidence{{Observed: "PasswordAuthentication no", Detail: source}}
			return out
		}
		out := skeleton(m, finding.StatusWarning)
		if v.Policy.Profile == "strict" {
			out.Status = finding.StatusFail
		}
		out.Evidence = []finding.Evidence{{Observed: "PasswordAuthentication " + val, Expected: "no only after an independent key login", Detail: source}}
		out.ManualSteps = sshGuardText
		return out
	}}
}

const sshGuardText = "Keep the current session. Prove an alternate administrator and a new connection before changing SSH access. Hardenora will not apply this change."

func sshApplies(_ context.Context, v hostview.View) Applicability {
	if sshPresent(v) {
		return Applicability{Applies: true}
	}
	return Applicability{Applies: false, Reason: "OpenSSH server is not installed"}
}

func sshValue(ctx context.Context, v hostview.View, m Meta, key string) (string, string, finding.Finding) {
	if v.HasTool("sshd") {
		res, err := v.Command(ctx, "sshd", "-T")
		if err == nil {
			eff := ParseSSHDEffective(res.Stdout)
			if val, ok := eff[key]; ok && val != "" {
				return val, "sshd -T", finding.Finding{}
			}
		}
	}
	b, err := v.Read("/etc/ssh/sshd_config")
	if err != nil {
		f := skeleton(m, finding.StatusUnknown)
		f.Evidence = []finding.Evidence{{Detail: "sshd_config is not readable and sshd -T is unavailable"}}
		return "", "", f
	}
	parsed := ParseSSHDConfig(string(b))
	if parsed.HasMatch || len(parsed.Includes) > 0 {
		f := skeleton(m, finding.StatusUnknown)
		f.Evidence = []finding.Evidence{{Detail: "Match or Include is present and the effective sshd -T value is unavailable"}}
		return "", "", f
	}
	val := parsed.Values[key]
	if val == "" {
		f := skeleton(m, finding.StatusUnknown)
		f.Evidence = []finding.Evidence{{Detail: key + " is unset in the main file and the effective value is unavailable"}}
		return "", "", f
	}
	return val, "main file only", finding.Finding{}
}

func sshConfigPerms() Rule {
	m := Meta{
		ID: "SSH-003", Title: "SSH configuration file permissions", Category: "ssh",
		Severity: finding.Medium, ChangeRisk: finding.RiskModerate,
		Rationale:  "A world-writable SSH configuration can change who is allowed to log in.",
		Impact:     "Modes are not changed automatically.",
		References: []finding.Reference{ref("sshd_config", "https://man.openbsd.org/sshd_config")},
	}
	return fnRule{meta: m, applies: sshApplies, audit: func(_ context.Context, v hostview.View) finding.Finding {
		info, err := v.Lstat("/etc/ssh/sshd_config")
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			return f
		}
		if info.Mode.Perm()&0o022 != 0 {
			f := skeleton(m, finding.StatusFail)
			f.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("mode %o", info.Mode.Perm()), Expected: "not writable by group or others"}}
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("mode %o", info.Mode.Perm())}}
		return f
	}}
}

func sshHostKeys() Rule {
	m := Meta{
		ID: "SSH-004", Title: "SSH host private key permissions", Category: "ssh",
		Severity: finding.High, ChangeRisk: finding.RiskModerate,
		Rationale:  "A world-readable host private key allows impersonation of the server.",
		Impact:     "Keys are not rewritten or deleted.",
		References: []finding.Reference{ref("sshd", "https://man.openbsd.org/sshd")},
	}
	return fnRule{meta: m, applies: sshApplies, audit: func(_ context.Context, v hostview.View) finding.Finding {
		entries, err := v.ReadDir("/etc/ssh")
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			return f
		}
		var bad []string
		seen := 0
		for _, e := range entries {
			if e.Dir || !strings.HasPrefix(e.Name, "ssh_host_") || !strings.HasSuffix(e.Name, "_key") {
				continue
			}
			seen++
			if e.Mode.Perm()&0o044 != 0 {
				bad = append(bad, e.Name)
			}
		}
		if seen == 0 {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "no host private keys were visible"}}
			return f
		}
		if len(bad) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "host private keys are not group or world readable"}}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(bad, ",")}}
		f.ManualSteps = "Restore root-only mode. Do not print the key."
		return f
	}}
}

func sshMaxAuth() Rule {
	m := Meta{
		ID: "SSH-005", Title: "SSH MaxAuthTries", Category: "ssh",
		Severity: finding.Medium, ChangeRisk: finding.RiskModerate,
		Rationale:  "A high authentication attempt limit helps online guessing.",
		Impact:     "Not applied. Lowering it can interrupt legitimate clients.",
		References: []finding.Reference{ref("MaxAuthTries", "https://man.openbsd.org/sshd_config")},
	}
	return fnRule{meta: m, applies: sshApplies, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		val, source, f := sshValue(ctx, v, m, "maxauthtries")
		if f.Status != "" {
			return f
		}
		n, err := fmt.Sscan(val, new(int))
		_ = n
		var tries int
		if _, err = fmt.Sscanf(val, "%d", &tries); err != nil {
			out := skeleton(m, finding.StatusUnknown)
			out.Evidence = []finding.Evidence{{Observed: val, Detail: source}}
			return out
		}
		if tries > 0 && tries <= 4 {
			out := skeleton(m, finding.StatusPass)
			out.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("MaxAuthTries %d", tries), Detail: source}}
			return out
		}
		out := skeleton(m, finding.StatusWarning)
		out.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("MaxAuthTries %d", tries), Expected: "4 or fewer", Detail: source}}
		out.ManualSteps = "Lower MaxAuthTries only with a tested client."
		return out
	}}
}

func sshX11() Rule {
	m := Meta{
		ID: "SSH-006", Title: "SSH X11 forwarding", Category: "ssh",
		Severity: finding.Low, ChangeRisk: finding.RiskModerate,
		Rationale:  "X11 forwarding is rarely needed on a server and extends the SSH trust boundary.",
		Impact:     "Not applied.",
		References: []finding.Reference{ref("X11Forwarding", "https://man.openbsd.org/sshd_config")},
	}
	return fnRule{meta: m, applies: sshApplies, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		val, source, f := sshValue(ctx, v, m, "x11forwarding")
		if f.Status != "" {
			return f
		}
		if strings.EqualFold(val, "no") {
			out := skeleton(m, finding.StatusPass)
			out.Evidence = []finding.Evidence{{Observed: "X11Forwarding no", Detail: source}}
			return out
		}
		out := skeleton(m, finding.StatusWarning)
		out.Evidence = []finding.Evidence{{Observed: "X11Forwarding " + val, Detail: source}}
		out.ManualSteps = "Disable X11 forwarding when no administrator needs it."
		return out
	}}
}

func sshEffective() Rule {
	m := Meta{
		ID: "SSH-007", Title: "Effective SSH configuration", Category: "ssh",
		Severity: finding.Medium, ChangeRisk: finding.RiskLow,
		Rationale:  "Include and Match blocks mean a single line in sshd_config is not the effective policy.",
		Impact:     "No configuration change. sshd -t is a syntax check only when the binary is available.",
		References: []finding.Reference{ref("sshd", "https://man.openbsd.org/sshd")},
	}
	return fnRule{meta: m, applies: sshApplies, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		if !v.HasTool("sshd") {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "sshd is not available, so the effective configuration was not checked"}}
			return f
		}
		if _, err := v.Command(ctx, "sshd", "-t"); err != nil {
			f := skeleton(m, finding.StatusFail)
			f.Evidence = []finding.Evidence{{Observed: "sshd -t failed", Expected: "valid syntax"}}
			f.ManualSteps = "Fix the configuration before any reload. Do not reload sshd from Hardenora."
			return f
		}
		if _, err := v.Command(ctx, "sshd", "-T"); err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "sshd -t passed but sshd -T failed"}}
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: "sshd -t and sshd -T completed"}}
		return f
	}}
}

func sshSocket() Rule {
	m := Meta{
		ID: "SSH-008", Title: "SSH socket activation", Category: "ssh",
		Severity: finding.Info, ChangeRisk: finding.RiskHigh,
		Rationale:  "Socket activation can keep a listener even when the ssh service unit looks inactive.",
		Impact:     "Units are not stopped or masked.",
		References: []finding.Reference{ref("systemd.socket", "https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html")},
	}
	return fnRule{meta: m, applies: sshApplies, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		if !v.HasTool("systemctl") {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "systemctl is unavailable"}}
			return f
		}
		res, err := v.Command(ctx, "systemctl", "is-active", "ssh.socket")
		state := strings.TrimSpace(res.Stdout)
		if err == nil && state == "active" {
			f := skeleton(m, finding.StatusWarning)
			f.Evidence = []finding.Evidence{{Observed: "ssh.socket is active"}}
			f.ManualSteps = "Include the socket unit in any SSH change review. Do not stop it automatically."
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: "ssh.socket is not active"}}
		return f
	}}
}

func fwBackend() Rule {
	m := Meta{
		ID: "FW-001", Title: "Firewall backend detection", Category: "firewall",
		Severity: finding.High, ChangeRisk: finding.RiskHigh,
		Rationale:  "A host without a visible firewall backend may accept traffic the operator assumes is blocked.",
		Impact:     "The firewall is never flushed, reset, or rewritten.",
		References: []finding.Reference{ref("UFW", "https://help.ubuntu.com/community/UFW")},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		if len(v.Snap.FirewallBackends) == 0 {
			f := skeleton(m, finding.StatusWarning)
			f.Evidence = []finding.Evidence{{Observed: "no known firewall command was found", Expected: "an identified backend"}}
			f.ManualSteps = "Identify the backend before any firewall change."
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(v.Snap.FirewallBackends, ","), Detail: "presence of a command is not proof of an active policy"}}
		return f
	}}
}

func fwPolicy() Rule {
	m := Meta{
		ID: "FW-002", Title: "Inbound firewall policy", Category: "firewall",
		Severity: finding.High, ChangeRisk: finding.RiskDisruptive,
		Rationale:  "An allow-all inbound policy exposes every listener. Changing the default policy can also cut SSH.",
		Impact:     "No policy is installed and no rule is deleted.",
		References: []finding.Reference{ref("UFW", "https://help.ubuntu.com/community/UFW")},
	}
	return fnRule{meta: m, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		if !v.HasTool("ufw") {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "ufw is not installed; other backends are not treated as a pass"}}
			return f
		}
		res, err := v.Command(ctx, "ufw", "status", "verbose")
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "ufw status could not be read"}}
			return f
		}
		text := strings.ToLower(res.Stdout)
		if strings.Contains(text, "status: inactive") {
			f := skeleton(m, finding.StatusWarning)
			f.Evidence = []finding.Evidence{{Observed: "ufw inactive"}}
			f.ManualSteps = "Do not enable a default deny until SSH and service ports are listed."
			return f
		}
		if strings.Contains(text, "deny (incoming)") || strings.Contains(text, "reject (incoming)") {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "incoming default is deny or reject", Detail: "local status is not proof of internet exposure"}}
			return f
		}
		f := skeleton(m, finding.StatusUnknown)
		f.Evidence = []finding.Evidence{{Detail: "incoming default policy was not recognized"}}
		return f
	}}
}

func fwDocker() Rule {
	m := Meta{
		ID: "FW-003", Title: "Docker packet path", Category: "firewall",
		Severity: finding.High, ChangeRisk: finding.RiskDisruptive,
		Rationale:  "UFW does not by itself filter ports published by Docker's packet path.",
		Impact:     "Docker chains, published ports, and the Docker firewall are not modified.",
		References: []finding.Reference{ref("Docker packet filtering", "https://docs.docker.com/engine/network/packet-filtering-firewalls/")},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		if !v.Snap.Capabilities["docker"] && !v.Snap.Capabilities["docker_socket"] && v.Snap.Container != "docker" {
			f := skeleton(m, finding.StatusNotApplicable)
			f.Evidence = []finding.Evidence{{Detail: "Docker was not detected"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{
			Observed: "Docker is present",
			Expected: "published ports reviewed against the real packet path",
			Detail:   "Hardenora does not flush chains or disable Docker firewalling",
		}}
		f.ManualSteps = "Review published ports and DOCKER-USER only for the iptables backend in use. Do not reset the firewall."
		return f
	}}
}

func fwIPv6() Rule {
	m := Meta{
		ID: "FW-004", Title: "IPv6 firewall visibility", Category: "firewall",
		Severity: finding.Medium, ChangeRisk: finding.RiskHigh,
		Rationale:  "An IPv4-only review misses listeners on IPv6. Disabling IPv6 is not a default control.",
		Impact:     "IPv6 is not disabled.",
		References: []finding.Reference{ref("IPv6 firewall guidance", "https://docs.docker.com/engine/network/packet-filtering-firewalls/")},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		b, err := v.Read("/proc/net/tcp6")
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "IPv6 listener table is not readable"}}
			return f
		}
		ls, _ := ParseProcNet(string(b), true)
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("%d IPv6 listeners visible", len(ls)), Detail: "visibility is not a claim that policy drops them"}}
		return f
	}}
}

func netDBListeners() Rule {
	m := Meta{
		ID: "NET-001", Title: "Database and cache listeners", Category: "network",
		Severity: finding.High, ChangeRisk: finding.RiskHigh,
		Rationale:  "Database and cache ports are usually private. An unknown listener is a finding, not a reason to close it.",
		Impact:     "No port is closed and no service is restarted.",
		References: []finding.Reference{ref("proc net", "https://man7.org/linux/man-pages/man5/proc.5.html")},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		ls, ok := readListeners(v)
		if !ok {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "listener table is not readable"}}
			return f
		}
		watch := map[int]string{3306: "mysql", 5432: "postgres", 6379: "redis", 27017: "mongodb", 11211: "memcached"}
		var hits []string
		for _, l := range ls {
			name, watched := watch[l.Port]
			if !watched || isLoopback(l.Address) {
				continue
			}
			hits = append(hits, fmt.Sprintf("%s:%d", name, l.Port))
		}
		if len(hits) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "watched data ports are not listening beyond loopback", Detail: "absence here is not proof a socket is firewalled"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(hits, ","), Expected: "loopback or a reviewed private address"}}
		f.ManualSteps = "Confirm the bind address and firewall with the operator. Do not restart the database."
		return f
	}}
}

func netForward() Rule {
	m := Meta{
		ID: "NET-002", Title: "IP forwarding", Category: "network",
		Severity: finding.Medium, ChangeRisk: finding.RiskDisruptive,
		Rationale:  "Forwarding is required by Docker, VPN, and routed networks. Turning it off can cut production traffic.",
		Impact:     "Forwarding is never disabled.",
		References: []finding.Reference{ref("ip-sysctl", "https://docs.kernel.org/networking/ip-sysctl.html")},
	}
	return fnRule{meta: m, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		got, err := v.SysctlInt(ctx, "net.ipv4.ip_forward")
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "ip_forward is not readable"}}
			return f
		}
		needed := hasRole(v, "container-host") || hasRole(v, "vpn-gateway") || v.Snap.Capabilities["docker"] || v.Snap.Capabilities["docker_socket"]
		if got == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "ip_forward=0"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		if needed {
			f.Status = finding.StatusPass
			f.Severity = finding.Info
			f.Evidence = []finding.Evidence{{Observed: "ip_forward=1 and a container or VPN role is present", Detail: "left unchanged"}}
			return f
		}
		f.Evidence = []finding.Evidence{{Observed: "ip_forward=1", Expected: "0 only when no router, VPN, or container network needs it"}}
		f.ManualSteps = "Do not disable forwarding as a default hardening action."
		return f
	}}
}

func netRPFilter() Rule {
	m := Meta{
		ID: "NET-003", Title: "Reverse path filtering", Category: "network",
		Severity: finding.Medium, ChangeRisk: finding.RiskModerate,
		Rationale:  "Reverse-path filtering drops packets with unroutable sources. Strict mode can also break asymmetric routing.",
		Impact:     "Not changed automatically.",
		References: []finding.Reference{ref("ip-sysctl", "https://docs.kernel.org/networking/ip-sysctl.html")},
	}
	return fnRule{meta: m, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		got, err := v.SysctlInt(ctx, "net.ipv4.conf.all.rp_filter")
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			return f
		}
		if got >= 1 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("rp_filter=%d", got)}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: "rp_filter=0", Expected: "1 or 2 after a routing review"}}
		f.ManualSteps = "Do not enable strict filtering on a host with asymmetric or policy routing."
		return f
	}}
}

func netDNS() Rule {
	m := Meta{
		ID: "NET-004", Title: "DNS resolver configuration", Category: "network",
		Severity: finding.Low, ChangeRisk: finding.RiskModerate,
		Rationale:  "The resolver configuration shows whether name resolution is local. Hardenora does not change DNS.",
		Impact:     "resolv.conf is not edited.",
		References: []finding.Reference{ref("resolv.conf", "https://man7.org/linux/man-pages/man5/resolv.conf.5.html")},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		b, err := v.Read("/etc/resolv.conf")
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			return f
		}
		var servers int
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "nameserver ") {
				servers++
			}
		}
		if servers == 0 {
			f := skeleton(m, finding.StatusWarning)
			f.Evidence = []finding.Evidence{{Observed: "no nameserver line"}}
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("%d nameserver lines", servers), Detail: "addresses are not copied into the report"}}
		return f
	}}
}

func netIPv6() Rule {
	m := Meta{
		ID: "NET-005", Title: "IPv6 status", Category: "network",
		Severity: finding.Info, ChangeRisk: finding.RiskDisruptive,
		Rationale:  "IPv6 being enabled is not a failure. Disabling it can break clients and containers.",
		Impact:     "IPv6 is not disabled.",
		References: []finding.Reference{ref("IPv6 sysctl", "https://docs.kernel.org/networking/ip-sysctl.html")},
	}
	return fnRule{meta: m, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		got, err := v.Sysctl(ctx, "net.ipv6.conf.all.disable_ipv6")
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "IPv6 sysctl is not readable; this is not a pass"}}
			return f
		}
		f := skeleton(m, finding.StatusPass)
		state := "enabled"
		if strings.TrimSpace(got) == "1" {
			state = "disabled"
		}
		f.Evidence = []finding.Evidence{{Observed: "IPv6 " + state, Detail: "informational only"}}
		return f
	}}
}

func sshKex() Rule {
	m := Meta{
		ID: "SSH-009", Title: "Deprecated SSH key exchange", Category: "ssh",
		Severity: finding.Medium, ChangeRisk: finding.RiskHigh,
		Rationale:   "diffie-hellman-group1-sha1 and group14-sha1 are obsolete key-exchange methods.",
		Impact:      "The SSH configuration is not changed. Removing an algorithm can disconnect older clients.",
		Remediation: "manual",
		References:  []finding.Reference{ref("sshd_config", "https://man.openbsd.org/sshd_config")},
	}
	return fnRule{meta: m, applies: sshApplies, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		if !v.HasTool("sshd") {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "sshd -T is unavailable, so key exchange was not treated as a pass"}}
			return f
		}
		res, err := v.Command(ctx, "sshd", "-T")
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "sshd -T failed"}}
			return f
		}
		eff := ParseSSHDEffective(res.Stdout)
		kex := strings.ToLower(eff["kexalgorithms"])
		if kex == "" {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "sshd -T did not report kexalgorithms"}}
			return f
		}
		var bad []string
		for _, name := range []string{"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"} {
			if strings.Contains(kex, name) {
				bad = append(bad, name)
			}
		}
		if len(bad) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "deprecated diffie-hellman SHA-1 methods were not listed", Detail: "sshd -T"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(bad, ","), Expected: "absent from kexalgorithms", Detail: "sshd -T"}}
		f.ManualSteps = sshGuardText
		return f
	}}
}

func readListeners(v hostview.View) ([]Listener, bool) {
	var all []Listener
	ok := false
	if b, err := v.Read("/proc/net/tcp"); err == nil {
		ok = true
		ls, _ := ParseProcNet(string(b), false)
		all = append(all, ls...)
	}
	if b, err := v.Read("/proc/net/tcp6"); err == nil {
		ok = true
		ls, _ := ParseProcNet(string(b), true)
		all = append(all, ls...)
	}
	return all, ok
}

func isLoopback(addr string) bool {
	return addr == "127.0.0.1" || addr == "::1" || strings.HasPrefix(addr, "127.")
}
