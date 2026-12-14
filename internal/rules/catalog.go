package rules

// All returns the built-in catalog. Order is stable for reports.
func All() []Rule {
	var out []Rule
	out = append(out, osRules()...)
	out = append(out, accountRules()...)
	out = append(out, accessRules()...)
	out = append(out, kernelRules()...)
	out = append(out, hostExtraRules()...)
	out = append(out, stackRules()...)
	return out
}

// ByID returns one rule.
func ByID(id string) (Rule, bool) {
	for _, rule := range All() {
		if rule.Metadata().ID == id {
			return rule, true
		}
	}
	return nil, false
}

// IDs returns every rule ID.
func IDs() map[string]struct{} {
	out := make(map[string]struct{})
	for _, rule := range All() {
		out[rule.Metadata().ID] = struct{}{}
	}
	return out
}
