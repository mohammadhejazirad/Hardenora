// Package rules contains the typed audit catalog. YAML cannot add a command.
package rules

import (
	"context"

	"hardenora/internal/action"
	"hardenora/internal/finding"
	"hardenora/internal/hostview"
)

// Applicability is the evidence-backed decision to evaluate a rule.
type Applicability struct {
	Applies bool
	Reason  string
}

// Meta is stable rule documentation.
type Meta struct {
	ID          string
	Title       string
	Category    string
	Severity    string
	ChangeRisk  string
	Rationale   string
	Impact      string
	Remediation string
	References  []finding.Reference
}

// Rule is the catalog contract from PROJECT_SPEC section 7.
type Rule interface {
	Metadata() Meta
	Applies(ctx context.Context, v hostview.View) Applicability
	Audit(ctx context.Context, v hostview.View) finding.Finding
	Plan(ctx context.Context, v hostview.View, f finding.Finding) (action.Set, error)
}

type fnRule struct {
	meta    Meta
	applies func(context.Context, hostview.View) Applicability
	audit   func(context.Context, hostview.View) finding.Finding
	plan    func(context.Context, hostview.View, finding.Finding) (action.Set, error)
}

func (r fnRule) Metadata() Meta { return r.meta }

func (r fnRule) Applies(ctx context.Context, v hostview.View) Applicability {
	if r.applies == nil {
		return Applicability{Applies: true}
	}
	return r.applies(ctx, v)
}

func (r fnRule) Audit(ctx context.Context, v hostview.View) finding.Finding {
	if a := r.Applies(ctx, v); !a.Applies {
		f := skeleton(r.meta, finding.StatusNotApplicable)
		if a.Reason != "" {
			f.Evidence = []finding.Evidence{{Detail: a.Reason}}
		}
		return f
	}
	f := r.audit(ctx, v)
	if f.RuleID == "" {
		f.RuleID = r.meta.ID
	}
	if f.Title == "" {
		f.Title = r.meta.Title
	}
	if f.Category == "" {
		f.Category = r.meta.Category
	}
	if f.Severity == "" {
		f.Severity = r.meta.Severity
	}
	if f.Rationale == "" {
		f.Rationale = r.meta.Rationale
	}
	if f.ChangeRisk == "" {
		f.ChangeRisk = r.meta.ChangeRisk
	}
	if len(f.References) == 0 {
		f.References = r.meta.References
	}
	if f.Support == "" {
		f.Support = v.Snap.Support
	}
	return f
}

func (r fnRule) Plan(ctx context.Context, v hostview.View, f finding.Finding) (action.Set, error) {
	if r.plan != nil {
		return r.plan(ctx, v, f)
	}
	return manualPlan(r.meta, f), nil
}

func skeleton(m Meta, status string) finding.Finding {
	f := finding.Base(m.ID, m.Title, m.Category, m.Severity, m.ChangeRisk, m.Rationale, m.References)
	f.Status = status
	f.RemediationImpact = m.Impact
	return f
}

func manualPlan(m Meta, f finding.Finding) action.Set {
	if f.Status != finding.StatusFail && f.Status != finding.StatusWarning && f.Status != finding.StatusManualReview {
		return action.Set{}
	}
	return action.Set{Actions: []action.Action{{
		ID:         m.ID + "-manual",
		RuleID:     m.ID,
		Handler:    action.HandlerManual,
		Summary:    "Manual review. Hardenora will not change this control automatically.",
		ChangeRisk: m.ChangeRisk,
		Manual:     true,
		Reversible: false,
	}}}
}

func hasRole(v hostview.View, role string) bool {
	for _, r := range v.Policy.Roles {
		if r == role {
			return true
		}
	}
	return false
}

func ref(title, url string) finding.Reference {
	return finding.Reference{Title: title, URL: url}
}
