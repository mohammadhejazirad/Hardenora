package platform

import "strings"

// lifecycle returns supported, extended, eol, rolling, or unknown.
// Dates were reviewed on 2026-12-14 from vendor lifecycle pages. An unknown
// version is not reported as supported.
func lifecycle(id, version string) string {
	version = strings.TrimSpace(version)
	major := version
	if i := strings.IndexByte(version, '.'); i >= 0 {
		major = version[:i]
	}
	switch id {
	case "ubuntu":
		switch major {
		case "22", "24", "26":
			return "supported"
		case "18", "20":
			return "extended"
		case "14", "16", "25", "23", "21":
			return "eol"
		default:
			return "unknown"
		}
	case "debian":
		switch major {
		case "13":
			return "supported"
		case "12":
			return "extended"
		case "11", "10", "9":
			return "eol"
		default:
			return "unknown"
		}
	case "rhel", "rocky", "almalinux", "ol", "centos":
		switch major {
		case "8", "9", "10":
			return "supported"
		case "7", "6":
			return "eol"
		default:
			return "unknown"
		}
	case "fedora":
		switch major {
		case "44", "45":
			return "supported"
		case "43":
			return "extended"
		case "":
			return "unknown"
		default:
			return "eol"
		}
	case "amzn":
		switch version {
		case "2023":
			return "supported"
		case "2":
			return "eol"
		default:
			return "unknown"
		}
	case "opensuse-leap":
		switch version {
		case "15.6", "16.0":
			return "supported"
		default:
			return "unknown"
		}
	case "sles":
		switch major {
		case "15", "16":
			return "supported"
		default:
			return "unknown"
		}
	case "alpine":
		switch version {
		case "3.22", "3.23":
			return "supported"
		case "3.21":
			return "extended"
		case "":
			return "unknown"
		default:
			if strings.HasPrefix(version, "3.2") || strings.HasPrefix(version, "3.1") {
				return "eol"
			}
			return "unknown"
		}
	case "arch", "artix", "gentoo", "void", "opensuse-tumbleweed", "nixos":
		return "rolling"
	default:
		return "unknown"
	}
}
