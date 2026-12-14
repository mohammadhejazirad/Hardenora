// Package action describes typed changes. Rule files cannot carry shell commands.
package action

// Handlers the executor knows. Anything else is refused.
const (
	HandlerManual = "manual"
	HandlerSysctl = "sysctl_dropin"
)

// ManagedSysctlPath is the only host file the low-risk handler may replace.
const ManagedSysctlPath = "/etc/sysctl.d/99-hardenora.conf"

// Action is one idempotent change or an explicit manual record.
type Action struct {
	ID          string            `json:"id"`
	RuleID      string            `json:"rule_id"`
	Handler     string            `json:"handler"`
	Summary     string            `json:"summary"`
	ChangeRisk  string            `json:"change_risk"`
	Manual      bool              `json:"manual"`
	Reversible  bool              `json:"reversible"`
	ChangesHost bool              `json:"changes_host"`
	Path        string            `json:"path,omitempty"`
	Params      map[string]string `json:"params,omitempty"`
}

// Set is the planner output for one rule before merge.
type Set struct {
	Actions []Action `json:"actions,omitempty"`
	Notes   []string `json:"notes,omitempty"`
}

// Draft is a suggested low-risk change attached by a rule. The planner may drop it.
type Draft struct {
	Handler    string
	Summary    string
	ChangeRisk string
	Path       string
	Params     map[string]string
}
