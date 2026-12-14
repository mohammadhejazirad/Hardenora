// Package score computes the transparent Hardenora heuristic.
package score

import (
	"strconv"

	"hardenora/internal/finding"
)

// Result explains the score. A value of 100 is not a security guarantee.
type Result struct {
	Value         *float64 `json:"value"`
	Display       string   `json:"display"`
	Numerator     int      `json:"numerator"`
	Denominator   int      `json:"denominator"`
	Coverage      *float64 `json:"coverage"`
	CoverageNote  string   `json:"coverage_note,omitempty"`
	Pass          int      `json:"pass"`
	Fail          int      `json:"fail"`
	Warning       int      `json:"warning"`
	Unknown       int      `json:"unknown"`
	Error         int      `json:"error"`
	Skipped       int      `json:"skipped"`
	Manual        int      `json:"manual_review"`
	Excepted      int      `json:"excepted"`
	NotApplicable int      `json:"not_applicable"`
	CriticalOpen  int      `json:"critical_open"`
	HighOpen      int      `json:"high_open"`
}

// Compute implements sum(weights of passes) / sum(weights of passes and fails).
// Warning, Unknown, Error, Skipped, Manual Review, and Excepted stay outside
// the fraction. Info weights are zero.
func Compute(findings []finding.Finding) Result {
	var r Result
	applicable := 0
	for _, f := range findings {
		switch f.Status {
		case finding.StatusPass:
			r.Pass++
			w := finding.Weight(f.Severity)
			r.Numerator += w
			r.Denominator += w
			applicable++
		case finding.StatusFail:
			r.Fail++
			r.Denominator += finding.Weight(f.Severity)
			applicable++
			if f.Severity == finding.Critical {
				r.CriticalOpen++
			}
			if f.Severity == finding.High {
				r.HighOpen++
			}
		case finding.StatusWarning:
			r.Warning++
			applicable++
		case finding.StatusUnknown:
			r.Unknown++
			applicable++
		case finding.StatusError:
			r.Error++
			applicable++
		case finding.StatusSkipped:
			r.Skipped++
			applicable++
		case finding.StatusManualReview:
			r.Manual++
			applicable++
		case finding.StatusExcepted:
			r.Excepted++
			applicable++
		case finding.StatusNotApplicable:
			r.NotApplicable++
		default:
			r.Unknown++
			applicable++
		}
	}
	if r.Denominator == 0 {
		r.Display = "N/A"
	} else {
		v := float64(r.Numerator) / float64(r.Denominator) * 100
		r.Value = &v
		r.Display = strconv.FormatFloat(v, 'f', 1, 64)
	}
	if applicable == 0 {
		r.CoverageNote = "no applicable rules"
	} else {
		evaluated := r.Pass + r.Fail
		c := float64(evaluated) / float64(applicable) * 100
		r.Coverage = &c
		if c < 50 {
			r.CoverageNote = "coverage is low because many rules are not a definitive pass or fail"
		}
	}
	return r
}
