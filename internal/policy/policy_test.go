package policy

import (
	"strings"
	"testing"
	"time"
)

func TestRejectsUnknownFieldAndDuplicate(t *testing.T) {
	_, err := Parse(strings.NewReader("schema_version: 1\nprofile: balanced\nrun: id\n"), nil)
	if err == nil {
		t.Fatal("unknown field accepted")
	}
	dup := "schema_version: 1\nprofile: balanced\nprofile: strict\n"
	if _, err := Parse(strings.NewReader(dup), nil); err == nil {
		t.Fatal("duplicate key accepted")
	}
}

func TestExceptionDoesNotApplyWhenExpired(t *testing.T) {
	doc := Document{
		SchemaVersion: 1,
		Profile:       "balanced",
		Exceptions: []Exception{{
			RuleID: "SSH-001", Reason: "maintenance window", Owner: "ops",
			Expires: time.Now().Add(-time.Hour),
		}},
	}
	if err := doc.Validate(nil); err != nil {
		t.Fatal(err)
	}
	sel := doc.Select(time.Now())
	if _, ok := sel.ExceptionFor("SSH-001"); ok {
		t.Fatal("expired exception was active")
	}
}

func TestStrictDoesNotAutoApply(t *testing.T) {
	sel, err := Builtin("strict", []string{"web"})
	if err != nil {
		t.Fatal(err)
	}
	if sel.AllowsAuto("KRN-001") {
		t.Fatal("strict auto-applied")
	}
	bal, err := Builtin("balanced", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bal.AllowsAuto("KRN-001") {
		t.Fatal("balanced should allow low-risk rules")
	}
}

func TestHashIgnoresMapOrderAndIncludesScanRoots(t *testing.T) {
	a := Selection{
		Profile: "custom", Roles: []string{"web", "general"}, Connectivity: "offline",
		Remediate: map[string]bool{"KRN-002": true, "KRN-001": true},
		ScanRoots: []string{"/srv", "/var/www"},
	}
	b := Selection{
		Profile: "custom", Roles: []string{"general", "web"}, Connectivity: "offline",
		Remediate: map[string]bool{"KRN-001": true, "KRN-002": true},
		ScanRoots: []string{"/var/www", "/srv"},
	}
	if a.hash() != b.hash() {
		t.Fatalf("hash changed with order: %s %s", a.hash(), b.hash())
	}
	b.ScanRoots = []string{"/var/www"}
	if a.hash() == b.hash() {
		t.Fatal("scan roots were omitted from the policy hash")
	}
}
