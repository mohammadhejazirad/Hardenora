// Package audit evaluates rules without changing host configuration.
package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	"hardenora/internal/engine/score"
	"hardenora/internal/finding"
	"hardenora/internal/hostview"
	"hardenora/internal/policy"
	"hardenora/internal/rules"
	"hardenora/internal/security"
)

// Result is one completed audit. Individual Unknown results do not fail the run.
type Result struct {
	SchemaVersion string            `json:"schema_version"`
	ToolVersion   string            `json:"tool_version"`
	AuditID       string            `json:"audit_id"`
	GeneratedAt   time.Time         `json:"generated_at"`
	Profile       string            `json:"profile"`
	Roles         []string          `json:"roles"`
	PolicyHash    string            `json:"policy_hash"`
	Fingerprint   string            `json:"host_fingerprint"`
	Support       string            `json:"support"`
	Connectivity  string            `json:"connectivity"`
	Findings      []finding.Finding `json:"findings"`
	Score         score.Result      `json:"score"`
	RulesTotal    int               `json:"rules_total"`
	Evaluated     int               `json:"evaluated"`
}

// Run evaluates the catalog. It writes nothing on the host.
func Run(ctx context.Context, view hostview.View, sel policy.Selection, categories []string, version string) (Result, error) {
	if view.Now.IsZero() {
		view.Now = time.Now().UTC()
	}
	view.Policy = sel
	cat := map[string]struct{}{}
	for _, c := range categories {
		cat[c] = struct{}{}
	}
	res := Result{
		SchemaVersion: "1",
		ToolVersion:   version,
		AuditID:       newID(),
		GeneratedAt:   view.Now.UTC(),
		Profile:       sel.Profile,
		Roles:         append([]string(nil), sel.Roles...),
		PolicyHash:    sel.Hash,
		Fingerprint:   view.Snap.Fingerprint,
		Support:       view.Snap.Support,
		Connectivity:  sel.Connectivity,
	}
	for _, rule := range rules.All() {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		meta := rule.Metadata()
		res.RulesTotal++
		if len(cat) > 0 {
			if _, ok := cat[meta.Category]; !ok {
				continue
			}
		}
		f := rule.Audit(ctx, view)
		f = applyException(sel, f)
		f = redactFinding(f)
		res.Findings = append(res.Findings, f)
		res.Evaluated++
	}
	res.Score = score.Compute(res.Findings)
	return res, nil
}

func applyException(sel policy.Selection, f finding.Finding) finding.Finding {
	ex, ok := sel.ExceptionFor(f.RuleID)
	if !ok {
		return f
	}
	switch f.Status {
	case finding.StatusFail, finding.StatusWarning, finding.StatusManualReview:
		f.Status = finding.StatusExcepted
		f.Evidence = append(f.Evidence, finding.Evidence{
			Detail: "excepted until " + ex.Expires.UTC().Format(time.RFC3339) + " by " + ex.Owner + ": " + ex.Reason,
		})
	}
	return f
}

func redactFinding(f finding.Finding) finding.Finding {
	f.ManualSteps = security.Redact(f.ManualSteps)
	for i := range f.Evidence {
		f.Evidence[i].Observed = security.Redact(f.Evidence[i].Observed)
		f.Evidence[i].Expected = security.Redact(f.Evidence[i].Expected)
		f.Evidence[i].Detail = security.Redact(f.Evidence[i].Detail)
	}
	return f
}

func newID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "audit-unknown"
	}
	return hex.EncodeToString(b[:])
}
