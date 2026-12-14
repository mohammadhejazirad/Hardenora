package platform

import "strings"

// Support labels match PROJECT_SPEC section 5. Verified is not assigned in
// this tree because the Ubuntu VM matrix has not been executed.
const (
	SupportVerified     = "Verified"
	SupportPartial      = "Partial"
	SupportAuditOnly    = "Audit only"
	SupportExperimental = "Experimental"
	SupportUnsupported  = "Unsupported"
	SupportEOL          = "EOL"
)

// ApplyPolicy controls whether the executor may attempt a low-risk change.
const (
	ApplyDenied    = "denied"
	ApplyLowRisk   = "experimental_low_risk"
	ApplyAuditOnly = "audit_only"
	ApplyImmutable = "immutable"
)

// Family is the adapter family, not proof that Apply is safe.
type Family string

const (
	FamilyDebian  Family = "debian"
	FamilyRHEL    Family = "rhel"
	FamilySUSE    Family = "suse"
	FamilyAlpine  Family = "alpine"
	FamilyArch    Family = "arch"
	FamilyGentoo  Family = "gentoo"
	FamilyVoid    Family = "void"
	FamilyNix     Family = "nixos"
	FamilyAtomic  Family = "image"
	FamilyUnknown Family = "unknown"
)

// Classification is the support decision for one host.
type Classification struct {
	Family    Family
	Support   string
	Apply     string
	Lifecycle string
	Immutable bool
	Reason    string
}

// Classify decides support from identity only. A recognized name is not Verified.
func Classify(id string, like []string, version string) Classification {
	id = strings.ToLower(strings.TrimSpace(id))
	life := lifecycle(id, version)
	fam := familyOf(id, like)
	c := Classification{Family: fam, Lifecycle: life, Support: SupportAuditOnly, Apply: ApplyAuditOnly}
	switch fam {
	case FamilyAtomic, FamilyNix:
		c.Immutable = true
		c.Apply = ApplyImmutable
		c.Support = SupportAuditOnly
		c.Reason = "image-based or declarative host; direct changes are disabled"
	case FamilyUnknown:
		c.Support = SupportUnsupported
		c.Apply = ApplyDenied
		c.Reason = "unknown platform; generic read-only checks only"
	default:
		c.Reason = "recognized platform; Apply is not Verified on this release"
	}
	if life == "eol" {
		c.Support = SupportEOL
		c.Apply = ApplyDenied
		c.Reason = "embedded lifecycle table marks this release EOL; no automatic changes"
		return c
	}
	if life == "unknown" && fam != FamilyUnknown && !rolling(id) {
		c.Support = SupportAuditOnly
		c.Reason = "version is absent from the embedded lifecycle table"
	}
	if c.Apply == ApplyDenied || c.Apply == ApplyImmutable {
		return c
	}
	// A recognized family is not a license to change the host. Experimental
	// apply is a separate operator opt-in and is refused on the live root.
	switch fam {
	case FamilyDebian, FamilyRHEL, FamilySUSE, FamilyArch:
		if life == "supported" || life == "extended" || rolling(id) {
			c.Support = SupportExperimental
			c.Apply = ApplyAuditOnly
		}
	case FamilyAlpine, FamilyGentoo, FamilyVoid:
		c.Support = SupportAuditOnly
		c.Apply = ApplyAuditOnly
		c.Reason = "audit adapter only until an init-specific recovery path is tested"
	}
	return c
}

func rolling(id string) bool {
	switch id {
	case "arch", "artix", "gentoo", "void", "opensuse-tumbleweed", "nixos":
		return true
	default:
		return false
	}
}

func familyOf(id string, like []string) Family {
	switch id {
	case "ubuntu", "debian", "linuxmint", "pop":
		return FamilyDebian
	case "rhel", "centos", "rocky", "almalinux", "ol", "fedora", "amzn", "eurolinux", "miraclelinux":
		return FamilyRHEL
	case "sles", "sled", "opensuse", "opensuse-leap", "opensuse-tumbleweed":
		return FamilySUSE
	case "alpine":
		return FamilyAlpine
	case "arch", "artix", "manjaro":
		return FamilyArch
	case "gentoo":
		return FamilyGentoo
	case "void":
		return FamilyVoid
	case "nixos":
		return FamilyNix
	case "flatcar", "fedora-coreos", "coreos", "talos", "bottlerocket", "photon":
		return FamilyAtomic
	}
	for _, l := range like {
		switch l {
		case "debian", "ubuntu":
			if id == "" {
				return FamilyDebian
			}
			return FamilyDebian
		case "rhel", "fedora", "centos":
			return FamilyRHEL
		case "suse", "opensuse":
			return FamilySUSE
		case "arch":
			return FamilyArch
		}
	}
	if id == "" {
		return FamilyUnknown
	}
	return FamilyUnknown
}
