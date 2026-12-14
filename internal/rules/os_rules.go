package rules

import (
	"context"
	"fmt"
	"strings"

	"hardenora/internal/finding"
	"hardenora/internal/hostview"
)

func osRules() []Rule {
	return []Rule{osIdentity(), osLifecycle(), osKernel(), osReboot(), osContext(), osTime()}
}

func osIdentity() Rule {
	m := Meta{
		ID: "OS-001", Title: "Operating system identity", Category: "os",
		Severity: finding.Info, ChangeRisk: finding.RiskLow,
		Rationale:  "Hardening decisions depend on the distribution identity. A missing identity is not a pass.",
		Impact:     "No change is applied.",
		References: []finding.Reference{ref("os-release specification", "https://www.freedesktop.org/software/systemd/man/latest/os-release.html")},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		if v.Snap.OS.ID == "" {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Observed: "ID is empty", Expected: "a readable ID in os-release"}}
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("%s %s", v.Snap.OS.ID, v.Snap.OS.VersionID)}}
		return f
	}}
}

func osLifecycle() Rule {
	m := Meta{
		ID: "OS-002", Title: "Distribution lifecycle", Category: "os",
		Severity: finding.High, ChangeRisk: finding.RiskIrreversible,
		Rationale: "An end-of-life release no longer receives the vendor's normal security maintenance. Hardenora does not upgrade the operating system.",
		Impact:    "Upgrade is manual. No package upgrade is performed.",
		References: []finding.Reference{
			ref("Ubuntu release cycle", "https://ubuntu.com/about/release-cycle"),
			ref("Debian releases", "https://www.debian.org/releases/"),
		},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		switch v.Snap.Lifecycle {
		case "supported", "rolling":
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: v.Snap.Lifecycle}}
			return f
		case "extended":
			f := skeleton(m, finding.StatusWarning)
			f.Evidence = []finding.Evidence{{Observed: "standard support has ended or the release is in extended maintenance"}}
			return f
		case "eol":
			f := skeleton(m, finding.StatusFail)
			f.Evidence = []finding.Evidence{{Observed: "embedded lifecycle table marks this release EOL"}}
			f.ManualSteps = "Plan a vendor-supported upgrade. Hardenora will not upgrade packages or reboot."
			return f
		default:
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Observed: "version is not in the embedded lifecycle table"}}
			return f
		}
	}}
}

func osKernel() Rule {
	m := Meta{
		ID: "OS-003", Title: "Kernel version is visible", Category: "os",
		Severity: finding.Info, ChangeRisk: finding.RiskLow,
		Rationale:  "Kernel identity is required to interpret sysctl availability.",
		Impact:     "No change.",
		References: []finding.Reference{ref("proc filesystem", "https://man7.org/linux/man-pages/man5/proc.5.html")},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		if v.Snap.Kernel == "" {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Observed: "kernel version unreadable"}}
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: v.Snap.Kernel}}
		return f
	}}
}

func osReboot() Rule {
	m := Meta{
		ID: "OS-004", Title: "Pending reboot", Category: "os",
		Severity: finding.Medium, ChangeRisk: finding.RiskDisruptive,
		Rationale:  "A pending reboot means some security updates are not yet effective.",
		Impact:     "Reboot is never automatic.",
		References: []finding.Reference{ref("needrestart and reboot notification", "https://documentation.ubuntu.com/server/how-to/software/automatic-updates/")},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		if v.Snap.PendingReboot {
			f := skeleton(m, finding.StatusWarning)
			f.Evidence = []finding.Evidence{{Observed: "/var/run/reboot-required exists"}}
			f.ManualSteps = "Schedule a reboot. Hardenora will not reboot the host."
			return f
		}
		if _, err := v.Lstat("/var/run"); err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "/var/run is not visible"}}
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: "reboot-required flag is absent"}}
		return f
	}}
}

func osContext() Rule {
	m := Meta{
		ID: "OS-005", Title: "Virtualization and container context", Category: "os",
		Severity: finding.Info, ChangeRisk: finding.RiskLow,
		Rationale:  "Container and image-based hosts do not have the same change surface as a full server.",
		Impact:     "Apply stays disabled on immutable hosts.",
		References: []finding.Reference{ref("systemd-detect-virt", "https://www.freedesktop.org/software/systemd/man/latest/systemd-detect-virt.html")},
	}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		f := skeleton(m, finding.StatusPass)
		observed := "bare metal or undetected"
		if v.Snap.Container != "" {
			observed = "container:" + v.Snap.Container
			f.Status = finding.StatusWarning
			f.ManualSteps = "Do not treat a container audit as a full host audit."
		}
		if v.Snap.Virtualization != "" {
			observed += " virt:" + v.Snap.Virtualization
		}
		f.Evidence = []finding.Evidence{{Observed: observed}}
		return f
	}}
}

func osTime() Rule {
	m := Meta{
		ID: "OS-006", Title: "Time synchronization evidence", Category: "os",
		Severity: finding.Medium, ChangeRisk: finding.RiskModerate,
		Rationale:  "Skewed clocks break TLS, logs, and authentication. Hardenora does not change NTP servers.",
		Impact:     "Manual time-source review only.",
		References: []finding.Reference{ref("timedatectl", "https://www.freedesktop.org/software/systemd/man/latest/timedatectl.html")},
	}
	return fnRule{meta: m, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		if !v.HasTool("timedatectl") {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "timedatectl is not installed"}}
			return f
		}
		res, err := v.Command(ctx, "timedatectl", "show", "-p", "NTPSynchronized", "--value")
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "timedatectl could not be read"}}
			return f
		}
		val := strings.TrimSpace(res.Stdout)
		if val == "yes" {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "NTPSynchronized=yes"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: "NTPSynchronized=" + val, Expected: "yes"}}
		f.ManualSteps = "Enable a trusted NTP client without changing DNS or unrelated routes."
		return f
	}}
}
