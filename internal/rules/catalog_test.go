package rules

import (
	"regexp"
	"testing"

	"hardenora/internal/security"
)

func TestCatalogIsUniqueAndDocumented(t *testing.T) {
	idRe := regexp.MustCompile(`^[A-Z][A-Z0-9]*-[0-9]{3}$`)
	seen := map[string]struct{}{}
	for _, rule := range All() {
		m := rule.Metadata()
		if _, ok := seen[m.ID]; ok {
			t.Fatalf("duplicate %s", m.ID)
		}
		seen[m.ID] = struct{}{}
		if !idRe.MatchString(m.ID) || m.Title == "" || m.Rationale == "" || len(m.References) == 0 {
			t.Fatalf("incomplete metadata %#v", m)
		}
		if security.ContainsArabicScript(m.Title + m.Rationale) {
			t.Fatalf("non-english rule %s", m.ID)
		}
	}
	if len(seen) < 50 {
		t.Fatalf("catalog has %d rules", len(seen))
	}
}
