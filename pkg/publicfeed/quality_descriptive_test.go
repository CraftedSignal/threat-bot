package publicfeed

import "testing"

// Failure modes: a concrete descriptive workaround is rejected for lacking an
// imperative; negation, speculation, an attacker action, or inventory changes
// are incorrectly accepted as mitigation. Expected results are independent of
// the action recognizer.
func TestDescriptiveMitigationResponse(t *testing.T) {
	for _, tc := range []struct {
		name, response string
		valid          bool
	}{
		{"feature toggle", "SQL expressions are enabled by default from WidgetServer 13.1.0. For affected versions (12.1.10, 12.2.8, 12.3.6, 12.4.2, and 13.0.0), disabling the 'queryExpressions' feature toggle prevents the issue.", true},
		{"restriction", "Restricting the management endpoint to trusted networks mitigates the vulnerability.", true},
		{"remove component", "Removing the affected plugin blocks exploitation of this vulnerability.", true},
		{"negated", "Disabling the feature does not prevent exploitation.", false},
		{"uncertain", "Disabling the feature may prevent the issue.", false},
		{"expected", "Disabling the feature is expected to prevent the issue.", false},
		{"attacker action", "Attackers disabling security logging prevents detection of the attack.", false},
		{"inventory", "Removing the entry from the asset inventory prevents the issue.", false},
		{"no protective effect", "Disabling the feature prevents automatic updates.", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issues := ContentQualityIssues(ContentQualityInput{HasCVE: true, Summary: "A server vulnerability.", Content: "## Overview\nThe server can execute attacker-supplied code.\n\n## Recommendation\n" + tc.response})
			if got := len(issues) == 0; got != tc.valid {
				t.Fatalf("valid=%v, want %v: %v", got, tc.valid, issues)
			}
		})
	}
}
