// Package planner turns an audit into a reviewable plan. It does not change the host.
package planner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"

	"hardenora/internal/action"
	"hardenora/internal/engine/audit"
	"hardenora/internal/finding"
	"hardenora/internal/hostview"
	"hardenora/internal/platform"
	"hardenora/internal/policy"
	"hardenora/internal/rules"
)

// Plan is bound to a host fingerprint and expires.
type Plan struct {
	SchemaVersion string          `json:"schema_version"`
	PlanID        string          `json:"plan_id"`
	CreatedAt     time.Time       `json:"created_at"`
	ExpiresAt     time.Time       `json:"expires_at"`
	Fingerprint   string          `json:"host_fingerprint"`
	PolicyHash    string          `json:"policy_hash"`
	Profile       string          `json:"profile"`
	Roles         []string        `json:"roles"`
	Support       string          `json:"support"`
	ApplyPolicy   string          `json:"apply_policy"`
	Preconditions []Precondition  `json:"preconditions"`
	Actions       []action.Action `json:"actions"`
	Blockers      []string        `json:"blockers,omitempty"`
	ActionHash    string          `json:"action_hash"`
	AuditID       string          `json:"audit_id"`
}

// Precondition is rechecked before Apply.
type Precondition struct {
	Name string `json:"name"`
	Hash string `json:"hash"`
}

// Build creates a plan from a fresh audit. Low-risk sysctl actions are merged.
func Build(ctx context.Context, view hostview.View, sel policy.Selection, result audit.Result) (Plan, error) {
	now := view.Now
	if now.IsZero() {
		now = result.GeneratedAt
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	p := Plan{
		SchemaVersion: "1",
		PlanID:        result.AuditID,
		CreatedAt:     now.UTC(),
		ExpiresAt:     now.UTC().Add(time.Hour),
		Fingerprint:   view.Snap.Fingerprint,
		PolicyHash:    sel.Hash,
		Profile:       sel.Profile,
		Roles:         append([]string(nil), sel.Roles...),
		Support:       view.Snap.Support,
		ApplyPolicy:   view.Snap.ApplyPolicy,
		AuditID:       result.AuditID,
	}
	if view.Snap.ApplyPolicy == platform.ApplyDenied || view.Snap.ApplyPolicy == platform.ApplyImmutable {
		p.Blockers = append(p.Blockers, "Apply is disabled for this platform: "+view.Snap.SupportReason)
	}
	byID := map[string]finding.Finding{}
	for _, f := range result.Findings {
		byID[f.RuleID] = f
	}
	var sysctl map[string]string
	for _, rule := range rules.All() {
		f, ok := byID[rule.Metadata().ID]
		if !ok {
			continue
		}
		set, err := rule.Plan(ctx, view, f)
		if err != nil {
			return Plan{}, err
		}
		for _, act := range set.Actions {
			if act.Handler == action.HandlerSysctl && !act.Manual && sel.AllowsAuto(act.RuleID) && lowRiskCandidate(view) {
				if sysctl == nil {
					sysctl = map[string]string{}
				}
				for k, v := range act.Params {
					sysctl[k] = v
				}
				continue
			}
			if act.Handler == action.HandlerSysctl {
				act.Handler = action.HandlerManual
				act.Manual = true
				act.ChangesHost = false
				act.Summary = "Recorded for review. Automatic apply is not allowed for this profile or platform."
			}
			p.Actions = append(p.Actions, act)
		}
	}
	if len(sysctl) > 0 {
		if raw, err := view.Read(action.ManagedSysctlPath); err == nil {
			for key, value := range rules.ParseManaged(string(raw)) {
				current, ok := sysctl[key]
				if !ok {
					sysctl[key] = value
					continue
				}
				if rules.Weaker(value, current) {
					sysctl[key] = value
				}
			}
		}
		body, err := rules.RenderSysctl(sysctl)
		if err != nil {
			return Plan{}, err
		}
		p.Actions = append([]action.Action{{
			ID:          "SYSCTL-SAFE",
			RuleID:      "KRN-001",
			Handler:     action.HandlerSysctl,
			Summary:     "Persist allowlisted kernel protections",
			ChangeRisk:  finding.RiskLow,
			Reversible:  true,
			ChangesHost: true,
			Path:        action.ManagedSysctlPath,
			Params:      sysctl,
		}}, p.Actions...)
		_ = body
	}
	sort.SliceStable(p.Actions, func(i, j int) bool { return p.Actions[i].ID < p.Actions[j].ID })
	pre, err := preconditions(view, sysctl)
	if err != nil {
		return Plan{}, err
	}
	p.Preconditions = pre
	hash, err := HashActions(p)
	if err != nil {
		return Plan{}, err
	}
	p.ActionHash = hash
	return p, nil
}

func preconditions(view hostview.View, keys map[string]string) ([]Precondition, error) {
	h := sha256.New()
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		val, _ := view.Sysctl(context.Background(), k)
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write([]byte(val))
		h.Write([]byte{0})
	}
	fileHash := "absent"
	if b, err := view.Read(action.ManagedSysctlPath); err == nil {
		sum := sha256.Sum256(b)
		fileHash = hex.EncodeToString(sum[:])
	}
	return []Precondition{
		{Name: "sysctl-current", Hash: hex.EncodeToString(h.Sum(nil))},
		{Name: "managed-file", Hash: fileHash},
	}, nil
}

// HashActions is the digest Apply recomputes. Timestamps are excluded.
func HashActions(p Plan) (string, error) {
	payload := struct {
		Fingerprint   string          `json:"fingerprint"`
		PolicyHash    string          `json:"policy_hash"`
		Profile       string          `json:"profile"`
		Roles         []string        `json:"roles"`
		Preconditions []Precondition  `json:"preconditions"`
		Actions       []action.Action `json:"actions"`
	}{p.Fingerprint, p.PolicyHash, p.Profile, p.Roles, p.Preconditions, p.Actions}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// lowRiskCandidate is a recognized family where the reversible sysctl handler
// may be planned. Apply still requires an explicit experimental opt-in and
// refuses the live root.
func lowRiskCandidate(view hostview.View) bool {
	snap := view.Snap
	if snap.Container != "" {
		return false
	}
	if snap.ApplyPolicy == platform.ApplyDenied || snap.ApplyPolicy == platform.ApplyImmutable {
		return false
	}
	return snap.Support == platform.SupportExperimental || snap.ApplyPolicy == platform.ApplyLowRisk
}

// Executable reports whether the plan has a host-changing action.
func Executable(p Plan) bool {
	for _, a := range p.Actions {
		if a.ChangesHost && !a.Manual && a.Handler == action.HandlerSysctl {
			return true
		}
	}
	return false
}
