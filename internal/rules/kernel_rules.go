package rules

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"hardenora/internal/action"
	"hardenora/internal/finding"
	"hardenora/internal/hostview"
)

// safeSysctl is the only runtime kernel state the low-risk handler may persist.
// It does not disable IPv6, forwarding, or swap.
var safeSysctl = map[string]int{
	"kernel.randomize_va_space": 2,
	"kernel.kptr_restrict":      1,
	"kernel.dmesg_restrict":     1,
	"fs.protected_symlinks":     1,
	"fs.protected_hardlinks":    1,
	"fs.protected_fifos":        1,
	"fs.protected_regular":      2,
}

func kernelRules() []Rule {
	return []Rule{
		sysctlMin("KRN-001", "Address space layout randomization", "kernel", finding.High,
			"kernel.randomize_va_space", 2,
			"ASLR makes memory corruption exploits less reliable.",
			"https://docs.kernel.org/admin-guide/sysctl/kernel.html"),
		sysctlMin("KRN-002", "Kernel pointer restriction", "kernel", finding.Medium,
			"kernel.kptr_restrict", 1,
			"Exposing kernel pointers helps local exploit development.",
			"https://docs.kernel.org/admin-guide/sysctl/kernel.html"),
		sysctlMin("KRN-003", "dmesg restriction", "kernel", finding.Low,
			"kernel.dmesg_restrict", 1,
			"The kernel log can reveal addresses and sensitive boot detail.",
			"https://docs.kernel.org/admin-guide/sysctl/kernel.html"),
		ptraceRule(),
		sysctlMin("KRN-005", "Symlink protection in sticky directories", "kernel", finding.Medium,
			"fs.protected_symlinks", 1,
			"Following attacker-controlled symlinks in sticky directories can overwrite files.",
			"https://docs.kernel.org/admin-guide/sysctl/fs.html"),
		sysctlMin("KRN-006", "Hardlink protection", "kernel", finding.Medium,
			"fs.protected_hardlinks", 1,
			"Hard links to files the user does not own can keep a replaced file alive.",
			"https://docs.kernel.org/admin-guide/sysctl/fs.html"),
		sysctlMin("KRN-007", "FIFO protection in sticky directories", "kernel", finding.Medium,
			"fs.protected_fifos", 1,
			"An unexpected FIFO in a sticky directory can impersonate a program's file.",
			"https://docs.kernel.org/admin-guide/sysctl/fs.html"),
		sysctlMin("KRN-008", "Regular-file protection in sticky directories", "kernel", finding.Medium,
			"fs.protected_regular", 2,
			"An unexpected regular file in a sticky directory can be opened in place of a new file.",
			"https://docs.kernel.org/admin-guide/sysctl/fs.html"),
		redirectRule("KRN-009", "Accept ICMP redirects", "net.ipv4.conf.all.accept_redirects", 0),
		redirectRule("KRN-010", "Send ICMP redirects", "net.ipv4.conf.all.send_redirects", 0),
		sourceRouteRule(),
	}
}

func sysctlMin(id, title, category, severity, key string, want int, rationale, url string) Rule {
	m := Meta{
		ID: id, Title: title, Category: category, Severity: severity,
		ChangeRisk: finding.RiskLow, Rationale: rationale,
		Impact:      "Balanced profile may persist this value in /etc/sysctl.d/99-hardenora.conf. It does not change forwarding or IPv6.",
		Remediation: "low_risk",
		References:  []finding.Reference{ref(key, url)},
	}
	audit := func(ctx context.Context, v hostview.View) finding.Finding {
		got, err := v.SysctlInt(ctx, key)
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: key + " is not readable"}}
			return f
		}
		if got >= want {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("%s=%d", key, got), Expected: fmt.Sprintf(">= %d", want)}}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("%s=%d", key, got), Expected: fmt.Sprintf(">= %d", want)}}
		return f
	}
	plan := func(ctx context.Context, v hostview.View, f finding.Finding) (action.Set, error) {
		if f.Status != finding.StatusFail {
			return action.Set{}, nil
		}
		if _, ok := safeSysctl[key]; !ok {
			return manualPlan(m, f), nil
		}
		return action.Set{Actions: []action.Action{{
			ID:          id + "-sysctl",
			RuleID:      id,
			Handler:     action.HandlerSysctl,
			Summary:     fmt.Sprintf("Persist %s=%d", key, want),
			ChangeRisk:  finding.RiskLow,
			Reversible:  true,
			ChangesHost: true,
			Path:        action.ManagedSysctlPath,
			Params:      map[string]string{key: strconv.Itoa(want)},
		}}}, nil
	}
	return fnRule{meta: m, audit: audit, plan: plan}
}

func ptraceRule() Rule {
	m := Meta{
		ID: "KRN-004", Title: "ptrace scope", Category: "kernel",
		Severity: finding.Medium, ChangeRisk: finding.RiskModerate,
		Rationale:   "Unrestricted ptrace lets a local user inspect another user's processes.",
		Impact:      "Not applied automatically. Restricting ptrace breaks some debuggers and profilers.",
		Remediation: "manual",
		References:  []finding.Reference{ref("Yama", "https://docs.kernel.org/admin-guide/LSM/Yama.html")},
	}
	return fnRule{meta: m, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		got, err := v.SysctlInt(ctx, "kernel.yama.ptrace_scope")
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "kernel.yama.ptrace_scope is not readable"}}
			return f
		}
		if got >= 1 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("ptrace_scope=%d", got)}}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: "ptrace_scope=0", Expected: "at least 1"}}
		f.ManualSteps = "Set kernel.yama.ptrace_scope only after confirming debuggers and agents still work."
		return f
	}}
}

func redirectRule(id, title, key string, want int) Rule {
	m := Meta{
		ID: id, Title: title, Category: "kernel",
		Severity: finding.Medium, ChangeRisk: finding.RiskModerate,
		Rationale:  "ICMP redirects can alter routing. Disabling them can also break some existing network designs, so this stays manual.",
		Impact:     "Not applied automatically.",
		References: []finding.Reference{ref("ip-sysctl", "https://docs.kernel.org/networking/ip-sysctl.html")},
	}
	return fnRule{meta: m, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		got, err := v.SysctlInt(ctx, key)
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: key + " is not readable"}}
			return f
		}
		if got == want {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("%s=%d", key, got)}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("%s=%d", key, got), Expected: fmt.Sprintf("%d", want)}}
		f.ManualSteps = "Change this sysctl only after confirming routers, VPN, and containers do not rely on it."
		return f
	}}
}

func sourceRouteRule() Rule {
	m := Meta{
		ID: "KRN-011", Title: "Accept source routing", Category: "kernel",
		Severity: finding.Medium, ChangeRisk: finding.RiskModerate,
		Rationale:  "Source routing lets a packet select its path and can bypass expected routing.",
		Impact:     "Not applied automatically.",
		References: []finding.Reference{ref("ip-sysctl", "https://docs.kernel.org/networking/ip-sysctl.html")},
	}
	return fnRule{meta: m, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		got, err := v.SysctlInt(ctx, "net.ipv4.conf.all.accept_source_route")
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "accept_source_route is not readable"}}
			return f
		}
		if got == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "accept_source_route=0"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("accept_source_route=%d", got), Expected: "0"}}
		f.ManualSteps = "Disable source routing only after a network review."
		return f
	}}
}

// RenderSysctl formats the managed drop-in. Keys outside the allowlist are rejected.
func RenderSysctl(values map[string]string) (string, error) {
	keys := make([]string, 0, len(values))
	for k, v := range values {
		want, ok := safeSysctl[k]
		if !ok {
			return "", fmt.Errorf("sysctl %s is not allowlisted", k)
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < want {
			return "", fmt.Errorf("sysctl %s value is below the allowlisted minimum", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("# Managed by Hardenora. Do not add keys by hand; rollback tracks this file.\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "%s = %s\n", k, values[k])
	}
	return b.String(), nil
}

// AllowlistedKey reports whether key is one of the reversible sysctl targets.
func AllowlistedKey(key string) bool {
	_, ok := safeSysctl[key]
	return ok
}

// ParseManaged keeps allowlisted keys whose persisted value is at least the
// minimum. Unknown keys and weaker values are ignored.
func ParseManaged(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		want, known := safeSysctl[key]
		n, err := strconv.Atoi(value)
		if !known || err != nil || n < want {
			continue
		}
		out[key] = value
	}
	return out
}

// Weaker reports whether next is a lower integer than prev.
func Weaker(prev, next string) bool {
	a, errA := strconv.Atoi(prev)
	b, errB := strconv.Atoi(next)
	if errA != nil || errB != nil {
		return true
	}
	return b < a
}
