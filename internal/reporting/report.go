// Package reporting renders audits without external assets or secrets.
package reporting

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"strings"

	"hardenora/internal/engine/audit"
	"hardenora/internal/finding"
	"hardenora/internal/security"
)

// WriteJSON writes a schema-versioned document to w.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// WriteText writes a stable English text report.
func WriteText(w io.Writer, res audit.Result) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Hardenora audit %s\n", res.AuditID)
	fmt.Fprintf(&b, "Generated: %s\n", res.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z"))
	fmt.Fprintf(&b, "Profile: %s\n", res.Profile)
	fmt.Fprintf(&b, "Roles: %s\n", strings.Join(res.Roles, ", "))
	fmt.Fprintf(&b, "Support: %s\n", res.Support)
	fmt.Fprintf(&b, "Score: %s\n", res.Score.Display)
	if res.Score.CriticalOpen > 0 {
		fmt.Fprintf(&b, "Critical findings: %d\n", res.Score.CriticalOpen)
	}
	fmt.Fprintf(&b, "Pass: %d  Fail: %d  Warning: %d  Unknown: %d  Excepted: %d  Not applicable: %d\n",
		res.Score.Pass, res.Score.Fail, res.Score.Warning, res.Score.Unknown, res.Score.Excepted, res.Score.NotApplicable)
	if res.Score.CoverageNote != "" {
		fmt.Fprintf(&b, "Coverage note: %s\n", res.Score.CoverageNote)
	}
	fmt.Fprintf(&b, "A score of 100 is not a guarantee and is not a certification.\n\n")
	for _, f := range res.Findings {
		fmt.Fprintf(&b, "[%s] %s %s (%s)\n", f.Status, f.RuleID, f.Title, f.Severity)
		for _, ev := range f.Evidence {
			if ev.Observed != "" {
				fmt.Fprintf(&b, "  observed: %s\n", ev.Observed)
			}
			if ev.Expected != "" {
				fmt.Fprintf(&b, "  expected: %s\n", ev.Expected)
			}
			if ev.Detail != "" {
				fmt.Fprintf(&b, "  detail: %s\n", ev.Detail)
			}
		}
		if f.ManualSteps != "" {
			fmt.Fprintf(&b, "  manual: %s\n", f.ManualSteps)
		}
	}
	_, err := io.WriteString(w, security.Redact(b.String()))
	return err
}

// WriteHTML writes a static page with escaped text and no external assets.
func WriteHTML(w io.Writer, res audit.Result) error {
	var b bytes.Buffer
	b.WriteString("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Hardenora audit</title>")
	b.WriteString("<style>body{font-family:sans-serif;background:#111;color:#eee}table{border-collapse:collapse;width:100%}td,th{border:1px solid #444;padding:4px;text-align:left}</style>")
	b.WriteString("</head><body><h1>Hardenora audit</h1>")
	fmt.Fprintf(&b, "<p>Score: %s. This is not a certification.</p>", html.EscapeString(res.Score.Display))
	b.WriteString("<table><thead><tr><th>Status</th><th>ID</th><th>Title</th><th>Severity</th></tr></thead><tbody>")
	for _, f := range res.Findings {
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
			html.EscapeString(f.Status), html.EscapeString(f.RuleID), html.EscapeString(f.Title), html.EscapeString(f.Severity))
	}
	b.WriteString("</tbody></table></body></html>\n")
	_, err := w.Write(b.Bytes())
	return err
}

// Change is one status difference between two audits.
type Change struct {
	RuleID string `json:"rule_id"`
	Title  string `json:"title"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// Compare diffs findings by rule ID. Profiles that differ are noted by the caller.
func Compare(before, after audit.Result) []Change {
	prev := map[string]finding.Finding{}
	for _, f := range before.Findings {
		prev[f.RuleID] = f
	}
	var out []Change
	seen := map[string]struct{}{}
	for _, f := range after.Findings {
		seen[f.RuleID] = struct{}{}
		old, ok := prev[f.RuleID]
		if !ok {
			out = append(out, Change{RuleID: f.RuleID, Title: f.Title, Before: "", After: f.Status})
			continue
		}
		if old.Status != f.Status {
			out = append(out, Change{RuleID: f.RuleID, Title: f.Title, Before: old.Status, After: f.Status})
		}
	}
	for id, old := range prev {
		if _, ok := seen[id]; !ok {
			out = append(out, Change{RuleID: id, Title: old.Title, Before: old.Status, After: ""})
		}
	}
	return out
}
