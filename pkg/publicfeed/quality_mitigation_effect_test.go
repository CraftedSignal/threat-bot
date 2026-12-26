package publicfeed

import "testing"

func TestDescriptiveMitigationRejectsDetectionLoss(t *testing.T) {
	for _, text := range []string{
		"Disabling security logging prevents the exploit from being detected.",
		"Disabling monitoring prevents attacks from being logged.",
	} {
		got := ContentQualityIssues(ContentQualityInput{HasCVE: true, Summary: "A server vulnerability.", Content: "## Overview\nThe server can execute attacker-supplied code.\n\n## Recommendation\n" + text})
		if len(got) == 0 {
			t.Errorf("non-protective response accepted: %s", text)
		}
	}
}
