package reporting

import (
	"bytes"
	"strings"
	"testing"

	"hardenora/internal/engine/audit"
	"hardenora/internal/engine/score"
	"hardenora/internal/finding"
)

func TestTextRedactsAndHTMLEscapes(t *testing.T) {
	res := audit.Result{
		AuditID: "a",
		Profile: "balanced",
		Score:   score.Result{Display: "N/A"},
		Findings: []finding.Finding{{
			Status: finding.StatusFail, RuleID: "X-001", Title: "token <script>",
			Severity: finding.High,
			Evidence: []finding.Evidence{{Observed: "password=hunter2", Detail: "<b>"}},
		}},
	}
	var text bytes.Buffer
	if err := WriteText(&text, res); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text.String(), "hunter2") {
		t.Fatal("secret remained in text")
	}
	var page bytes.Buffer
	if err := WriteHTML(&page, res); err != nil {
		t.Fatal(err)
	}
	html := page.String()
	if strings.Contains(html, "<script>") {
		t.Fatalf("unescaped html: %s", html)
	}
	if !strings.Contains(html, "&lt;script&gt;") {
		t.Fatalf("title not escaped: %s", html)
	}
}
