package rules

import (
	"context"
	"fmt"
	"strings"

	"hardenora/internal/finding"
	"hardenora/internal/hostview"
)

func accountRules() []Rule {
	return []Rule{accUID0(), accDupUID(), accDupGID(), accShadow(), accSudo(), accHomes(), accPerms(), accPAM()}
}

func accUID0() Rule {
	m := Meta{
		ID: "ACC-001", Title: "Extra UID 0 accounts", Category: "accounts",
		Severity: finding.Critical, ChangeRisk: finding.RiskHigh,
		Rationale:  "A second UID 0 account is an unconstrained administrator.",
		Impact:     "Accounts are never deleted or locked.",
		References: []finding.Reference{ref("passwd", "https://man7.org/linux/man-pages/man5/passwd.5.html")},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		entries, f, ok := readPasswd(m, v)
		if !ok {
			return f
		}
		var extra []string
		for _, e := range entries {
			if e.UID == 0 && e.Name != "root" {
				extra = append(extra, e.Name)
			}
		}
		if len(extra) == 0 {
			out := skeleton(m, finding.StatusPass)
			out.Evidence = []finding.Evidence{{Observed: "only root has UID 0"}}
			return out
		}
		out := skeleton(m, finding.StatusFail)
		out.Evidence = []finding.Evidence{{Observed: strings.Join(extra, ","), Expected: "only root"}}
		out.ManualSteps = "Review each UID 0 account. Do not delete it automatically."
		return out
	}}
}

func accDupUID() Rule {
	m := Meta{
		ID: "ACC-002", Title: "Duplicate UIDs", Category: "accounts",
		Severity: finding.High, ChangeRisk: finding.RiskHigh,
		Rationale:  "Shared UIDs make ownership and audit trails ambiguous.",
		Impact:     "No account is changed.",
		References: []finding.Reference{ref("passwd", "https://man7.org/linux/man-pages/man5/passwd.5.html")},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		entries, f, ok := readPasswd(m, v)
		if !ok {
			return f
		}
		return duplicates(m, entries, true)
	}}
}

func accDupGID() Rule {
	m := Meta{
		ID: "ACC-003", Title: "Duplicate GIDs", Category: "accounts",
		Severity: finding.Medium, ChangeRisk: finding.RiskModerate,
		Rationale:  "Duplicate GIDs make group ownership ambiguous.",
		Impact:     "No group is changed.",
		References: []finding.Reference{ref("group", "https://man7.org/linux/man-pages/man5/group.5.html")},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		b, err := v.Read("/etc/group")
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "group is not readable"}}
			return f
		}
		groups, _ := ParseGroup(string(b))
		seen := map[int]string{}
		var dups []string
		for _, e := range groups {
			if prev, ok := seen[e.GID]; ok {
				dups = append(dups, fmt.Sprintf("%d:%s,%s", e.GID, prev, e.Name))
			} else {
				seen[e.GID] = e.Name
			}
		}
		if len(dups) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "no duplicate GIDs"}}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(dups, " ")}}
		return f
	}}
}

func accShadow() Rule {
	m := Meta{
		ID: "ACC-004", Title: "Empty password fields", Category: "accounts",
		Severity: finding.Critical, ChangeRisk: finding.RiskHigh,
		Rationale:  "An empty shadow field can allow passwordless login.",
		Impact:     "Password fields are never rewritten.",
		References: []finding.Reference{ref("shadow", "https://man7.org/linux/man-pages/man5/shadow.5.html")},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		b, err := v.Read("/etc/shadow")
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "shadow is not readable; this is not a pass"}}
			return f
		}
		entries, _ := ParseShadow(string(b))
		var empty []string
		for _, e := range entries {
			if e.State == "empty" {
				empty = append(empty, e.Name)
			}
		}
		if len(empty) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "no empty password fields"}}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: "empty password field for " + strings.Join(empty, ",")}}
		f.ManualSteps = "Lock or set a password from a console session. Do not print the shadow file."
		return f
	}}
}

func accSudo() Rule {
	m := Meta{
		ID: "ACC-005", Title: "Unrestricted NOPASSWD sudo", Category: "accounts",
		Severity: finding.High, ChangeRisk: finding.RiskHigh,
		Rationale:  "NOPASSWD for every command removes a prompt and a checkpoint for full root access.",
		Impact:     "sudoers is not edited.",
		References: []finding.Reference{ref("sudoers", "https://www.sudo.ws/docs/man/sudoers.man/")},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		var files []string
		if _, err := v.Lstat("/etc/sudoers"); err == nil {
			files = append(files, "/etc/sudoers")
		}
		if entries, err := v.ReadDir("/etc/sudoers.d"); err == nil {
			for _, e := range entries {
				if e.Dir || strings.HasPrefix(e.Name, ".") || strings.Contains(e.Name, "/") {
					continue
				}
				files = append(files, "/etc/sudoers.d/"+e.Name)
			}
		}
		if len(files) == 0 {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "sudoers is not visible"}}
			return f
		}
		var hits []string
		unreadable := 0
		for _, path := range files {
			b, err := v.Read(path)
			if err != nil {
				unreadable++
				continue
			}
			for _, line := range strings.Split(string(b), "\n") {
				t := strings.TrimSpace(line)
				if t == "" || strings.HasPrefix(t, "#") {
					continue
				}
				upper := strings.ToUpper(strings.Join(strings.Fields(t), " "))
				if strings.Contains(upper, "NOPASSWD:") && strings.Contains(upper, "(ALL") && strings.Contains(upper, "ALL") {
					hits = append(hits, path)
					break
				}
			}
		}
		if unreadable == len(files) {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "sudoers could not be read"}}
			return f
		}
		if len(hits) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "no unrestricted NOPASSWD rule in readable sudoers files"}}
			if unreadable > 0 {
				f.Status = finding.StatusUnknown
				f.Evidence = append(f.Evidence, finding.Evidence{Detail: "some sudoers files were unreadable"})
			}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: "unrestricted NOPASSWD in " + strings.Join(hits, ",")}}
		f.ManualSteps = "Review with visudo -c from a console. Keep an alternate administrator session."
		return f
	}}
}

func accHomes() Rule {
	m := Meta{
		ID: "ACC-006", Title: "User home directory permissions", Category: "accounts",
		Severity: finding.Medium, ChangeRisk: finding.RiskModerate,
		Rationale:  "A world-writable home lets other local users plant files.",
		Impact:     "Home directories are not chmodded.",
		References: []finding.Reference{ref("passwd", "https://man7.org/linux/man-pages/man5/passwd.5.html")},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		entries, f, ok := readPasswd(m, v)
		if !ok {
			return f
		}
		var bad []string
		checked := 0
		for _, e := range entries {
			if e.UID < 1000 || e.Home == "" || e.Home == "/" || strings.Contains(e.Shell, "nologin") || strings.Contains(e.Shell, "false") {
				continue
			}
			info, err := v.Lstat(e.Home)
			if err != nil {
				continue
			}
			checked++
			if info.Mode.Perm()&0o002 != 0 {
				bad = append(bad, e.Name)
			}
		}
		if checked == 0 {
			out := skeleton(m, finding.StatusNotApplicable)
			out.Evidence = []finding.Evidence{{Detail: "no local login homes were visible"}}
			return out
		}
		if len(bad) == 0 {
			out := skeleton(m, finding.StatusPass)
			out.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("%d homes are not world-writable", checked)}}
			return out
		}
		out := skeleton(m, finding.StatusFail)
		out.Evidence = []finding.Evidence{{Observed: "world-writable home for " + strings.Join(bad, ",")}}
		out.ManualSteps = "Correct the mode from a reviewed change. Do not recursive chmod."
		return out
	}}
}

func accPerms() Rule {
	m := Meta{
		ID: "ACC-007", Title: "Account database permissions", Category: "accounts",
		Severity: finding.High, ChangeRisk: finding.RiskModerate,
		Rationale:  "World-writable account databases, or a world-readable shadow file, weaken authentication.",
		Impact:     "Modes are not changed automatically.",
		References: []finding.Reference{ref("shadow", "https://man7.org/linux/man-pages/man5/shadow.5.html")},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		var problems []string
		unknown := 0
		if info, err := v.Lstat("/etc/passwd"); err != nil {
			unknown++
		} else if info.Mode.Perm()&0o002 != 0 {
			problems = append(problems, "/etc/passwd is world-writable")
		}
		if info, err := v.Lstat("/etc/shadow"); err != nil {
			unknown++
		} else if info.Mode.Perm()&0o004 != 0 || info.Mode.Perm()&0o002 != 0 {
			problems = append(problems, "/etc/shadow is accessible by others")
		}
		if info, err := v.Lstat("/etc/sudoers"); err != nil {
			unknown++
		} else if info.Mode.Perm()&0o007 != 0 {
			problems = append(problems, "/etc/sudoers is accessible by others")
		}
		if len(problems) > 0 {
			f := skeleton(m, finding.StatusFail)
			f.Evidence = []finding.Evidence{{Observed: strings.Join(problems, "; ")}}
			f.ManualSteps = "Restore vendor modes. Do not recursive chmod."
			return f
		}
		if unknown == 3 {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "account files are not visible"}}
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: "readable account files are not world-accessible"}}
		if unknown > 0 {
			f.Status = finding.StatusUnknown
			f.Evidence = append(f.Evidence, finding.Evidence{Detail: "one or more account files could not be stat-ed"})
		}
		return f
	}}
}

func readPasswd(m Meta, v hostview.View) ([]PasswdEntry, finding.Finding, bool) {
	b, err := v.Read("/etc/passwd")
	if err != nil {
		f := skeleton(m, finding.StatusUnknown)
		f.Evidence = []finding.Evidence{{Detail: "passwd is not readable"}}
		return nil, f, false
	}
	entries, err := ParsePasswd(string(b))
	if err != nil {
		f := skeleton(m, finding.StatusError)
		f.Evidence = []finding.Evidence{{Detail: "passwd could not be parsed"}}
		return nil, f, false
	}
	return entries, finding.Finding{}, true
}

func duplicates(m Meta, entries []PasswdEntry, _ bool) finding.Finding {
	seen := map[int]string{}
	var dups []string
	for _, e := range entries {
		if prev, ok := seen[e.UID]; ok {
			dups = append(dups, fmt.Sprintf("%d:%s,%s", e.UID, prev, e.Name))
		} else {
			seen[e.UID] = e.Name
		}
	}
	if len(dups) == 0 {
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: "no duplicate UIDs"}}
		return f
	}
	f := skeleton(m, finding.StatusFail)
	f.Evidence = []finding.Evidence{{Observed: strings.Join(dups, " ")}}
	return f
}

func accPAM() Rule {
	m := Meta{
		ID: "ACC-008", Title: "PAM nullok", Category: "accounts",
		Severity: finding.High, ChangeRisk: finding.RiskHigh,
		Rationale:   "nullok lets an account authenticate when the password field is empty.",
		Impact:      "PAM stacks are not edited. Changing them can lock every login, including the console.",
		Remediation: "manual",
		References:  []finding.Reference{ref("pam_unix", "https://man7.org/linux/man-pages/man8/pam_unix.8.html")},
	}
	files := []string{
		"/etc/pam.d/common-password", "/etc/pam.d/common-auth",
		"/etc/pam.d/system-auth", "/etc/pam.d/password-auth",
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		seen := 0
		var hits []string
		for _, path := range files {
			b, err := v.Read(path)
			if err != nil {
				continue
			}
			seen++
			for _, line := range strings.Fields(string(b)) {
				if line == "nullok" || strings.HasPrefix(line, "nullok=") {
					hits = append(hits, path)
					break
				}
			}
		}
		if seen == 0 {
			f := skeleton(m, finding.StatusNotApplicable)
			f.Evidence = []finding.Evidence{{Detail: "no common PAM password stack was found"}}
			return f
		}
		if len(hits) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "nullok was not found in the common PAM stacks"}}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: "nullok in " + strings.Join(hits, ", "), Expected: "no nullok"}}
		f.ManualSteps = "Remove nullok only from a console session that can still log in if PAM rejects the change."
		return f
	}}
}
