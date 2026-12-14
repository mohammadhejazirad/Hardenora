package score

import (
	"testing"

	"hardenora/internal/finding"
)

func TestScoreExcludesUnknown(t *testing.T) {
	res := Compute([]finding.Finding{
		{Status: finding.StatusPass, Severity: finding.Medium},
		{Status: finding.StatusFail, Severity: finding.High},
		{Status: finding.StatusUnknown, Severity: finding.Critical},
		{Status: finding.StatusExcepted, Severity: finding.Critical},
		{Status: finding.StatusNotApplicable, Severity: finding.High},
	})
	if res.Denominator != 3+5 || res.Numerator != 3 {
		t.Fatalf("weights num=%d den=%d", res.Numerator, res.Denominator)
	}
	if res.Unknown != 1 || res.Excepted != 1 || res.NotApplicable != 1 || res.HighOpen != 1 {
		t.Fatalf("%+v", res)
	}
	if res.Value == nil || *res.Value > 40 {
		t.Fatalf("score: %+v", res.Value)
	}
}

func TestEmptyScoreIsNA(t *testing.T) {
	res := Compute(nil)
	if res.Display != "N/A" || res.Value != nil {
		t.Fatalf("%+v", res)
	}
}
