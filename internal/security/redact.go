package security

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	assignSecret = regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key|authorization|credential)\s*[:=]\s*\S+`)
	bearerSecret = regexp.MustCompile(`(?i)bearer\s+[a-z0-9._\-+/=]+`)
	pemSecret    = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)
	awsSecret    = regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)
)

// Redact replaces likely secrets with a fixed marker. It is applied to
// evidence, logs, and reports before they are stored or printed.
func Redact(s string) string {
	if s == "" {
		return s
	}
	out := pemSecret.ReplaceAllString(s, "[redacted-private-key]")
	out = bearerSecret.ReplaceAllString(out, "Bearer [redacted]")
	out = assignSecret.ReplaceAllString(out, "${1}=[redacted]")
	out = awsSecret.ReplaceAllString(out, "[redacted]")
	return out
}

// SanitizeTerminal strips C0 controls and ANSI CSI sequences from untrusted
// command output so it cannot rewrite the operator terminal.
func SanitizeTerminal(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			if i+1 < len(s) && s[i+1] == '[' {
				i += 2
				for i < len(s) {
					c := s[i]
					i++
					if (c >= 0x40 && c <= 0x7e) || i > len(s) {
						break
					}
				}
				continue
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		if r == '\n' || r == '\t' || unicode.IsPrint(r) {
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// ContainsArabicScript reports whether s contains Arabic-script runes.
// User-facing program text must not.
func ContainsArabicScript(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Arabic, r) {
			return true
		}
	}
	return false
}
