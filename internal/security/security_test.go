package security

import "testing"

func TestRedact(t *testing.T) {
	in := "password=hunter2 token: abcdef APP_KEY=secret\n-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
	out := Redact(in)
	if containsAny(out, "hunter2", "abcdef", "OPENSSH PRIVATE KEY") {
		t.Fatalf("secret remained: %s", out)
	}
}

func TestPathEscape(t *testing.T) {
	if _, err := Join("/tmp/root", "/etc/../etc/passwd"); err != nil {
		t.Fatal(err)
	}
	if _, err := CleanLogical("/etc/passwd"); err != nil {
		t.Fatal(err)
	}
	if _, err := CleanLogical("etc/passwd"); err == nil {
		t.Fatal("relative path accepted")
	}
	if _, err := CleanLogical("/etc/passwd\x00"); err == nil {
		t.Fatal("NUL accepted")
	}
}

func TestSanitizeANSI(t *testing.T) {
	got := SanitizeTerminal("ok\x1b[31mred\x1b[0m\n")
	if got != "okred\n" {
		t.Fatalf("%q", got)
	}
}

func containsAny(s string, parts ...string) bool {
	for _, p := range parts {
		if len(p) > 0 && contains(s, p) {
			return true
		}
	}
	return false
}

func contains(s, part string) bool {
	return len(s) >= len(part) && (s == part || len(part) == 0 || (len(s) > 0 && indexOf(s, part) >= 0))
}

func indexOf(s, part string) int {
	for i := 0; i+len(part) <= len(s); i++ {
		if s[i:i+len(part)] == part {
			return i
		}
	}
	return -1
}
