// Package finding defines audit result values shared by the engines.
package finding

// Status values match PROJECT_SPEC section 7. Unknown is never treated as Pass.
const (
	StatusPass          = "Pass"
	StatusFail          = "Fail"
	StatusWarning       = "Warning"
	StatusNotApplicable = "Not Applicable"
	StatusManualReview  = "Manual Review"
	StatusSkipped       = "Skipped"
	StatusError         = "Error"
	StatusUnknown       = "Unknown"
	StatusExcepted      = "Excepted"
)

// Severity is the impact of a weak control, independent of change risk.
const (
	Critical = "Critical"
	High     = "High"
	Medium   = "Medium"
	Low      = "Low"
	Info     = "Info"
)

// ChangeRisk is the operational risk of remediation.
const (
	RiskLow          = "Low"
	RiskModerate     = "Moderate"
	RiskHigh         = "High"
	RiskDisruptive   = "Disruptive"
	RiskIrreversible = "Irreversible"
)

// Weight returns the score weight. Info and unrecognized values contribute 0.
func Weight(severity string) int {
	switch severity {
	case Critical:
		return 8
	case High:
		return 5
	case Medium:
		return 3
	case Low:
		return 1
	default:
		return 0
	}
}

// CountsTowardScore reports whether a status is a definitive pass or fail.
func CountsTowardScore(status string) bool {
	return status == StatusPass || status == StatusFail
}

// Evidence is a redacted observation. It must not contain secrets.
type Evidence struct {
	Observed string `json:"observed,omitempty"`
	Expected string `json:"expected,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// Reference is a public source for a rule. Benchmark prose is not copied.
type Reference struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

// Finding is one rule evaluation.
type Finding struct {
	RuleID            string      `json:"rule_id"`
	Title             string      `json:"title"`
	Category          string      `json:"category"`
	Severity          string      `json:"severity"`
	Status            string      `json:"status"`
	ChangeRisk        string      `json:"change_risk,omitempty"`
	Rationale         string      `json:"rationale,omitempty"`
	RemediationImpact string      `json:"remediation_impact,omitempty"`
	Evidence          []Evidence  `json:"evidence,omitempty"`
	References        []Reference `json:"references,omitempty"`
	ManualSteps       string      `json:"manual_steps,omitempty"`
	Support           string      `json:"support,omitempty"`
}

// Base builds a finding from stable metadata. The caller sets status and evidence.
func Base(id, title, category, severity, risk, rationale string, refs []Reference) Finding {
	return Finding{
		RuleID:     id,
		Title:      title,
		Category:   category,
		Severity:   severity,
		ChangeRisk: risk,
		Rationale:  rationale,
		References: refs,
		Support:    "Audit only",
	}
}
