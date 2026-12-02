package pipeline

import (
	"context"
	"testing"
)

func TestGroundingDoesNotRepairSourceRatingAlreadyInBrief(t *testing.T) {
	const title = "[UPDATE] [mittel] Ansible: Mehrere Schwachstellen"
	const reason = "The source explicitly classifies the vulnerability as 'mittel' (medium), but this information is missing from the brief."
	for _, tc := range []struct {
		name, field, reason, brief string
		grounded                   bool
	}{
		{"rating already present", "severity", reason, "title: Ansible vulnerabilities\naffected_products: [Ansible]\nseverity: medium\n", true},
		{"incorrect field", "affected_products", reason, "title: Ansible vulnerabilities\naffected_products: [Ansible]\nseverity: medium\n", true},
		{"alternate observed phrasing", "affected_products", "The severity level 'mittel' (medium) is explicitly provided in the source but is missing from the brief.", "title: Ansible vulnerabilities\naffected_products: [Ansible]\nseverity: medium\n", true},
		{"wrong source rating in reason", "severity", "The source explicitly classifies the vulnerability as 'hoch' (high), but this information is missing from the brief.", "title: Ansible vulnerabilities\naffected_products: [Ansible]\nseverity: medium\n", false},
		{"different brief rating", "severity", reason, "title: Ansible vulnerabilities\naffected_products: [Ansible]\nseverity: high\n", false},
		{"missing brief rating", "severity", reason, "title: Ansible vulnerabilities\naffected_products: [Ansible]\n", false},
		{"impact still blocks", "severity", "The source explicitly classifies the vulnerability as 'mittel' (medium), but the brief overstates the impact and this information is missing from the brief.", "title: Ansible vulnerabilities\naffected_products: [Ansible]\nseverity: medium\n", false},
		{"product still blocks", "affected_products", "The brief omits an affected product listed in the source.", "title: Ansible vulnerabilities\naffected_products: [Ansible]\nseverity: medium\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checker := NewGroundingChecker(scriptedGroundingLLM{report: groundingReport{Issues: []groundingIssue{{
				Kind: groundingKindMaterialOmission, Field: tc.field, Subject: "Ansible", SourceQuote: title, Reason: tc.reason,
			}}}})
			result, err := checker.Check(context.Background(), title, "Ansible advisory.", tc.brief)
			if err != nil {
				t.Fatal(err)
			}
			if result.Grounded != tc.grounded {
				t.Fatalf("grounded = %v, issues = %v", result.Grounded, result.Issues)
			}
		})
	}
}

func TestGroundingKeepsUnrelatedFindingWithSatisfiedRating(t *testing.T) {
	const title = "[UPDATE] [mittel] Ansible: Mehrere Schwachstellen"
	checker := NewGroundingChecker(scriptedGroundingLLM{report: groundingReport{Issues: []groundingIssue{
		{Kind: groundingKindMaterialOmission, Field: "severity", Subject: "Ansible", SourceQuote: title,
			Reason: "The source explicitly classifies the vulnerability as 'mittel' (medium), but this information is missing from the brief."},
		{Kind: groundingKindUnsupported, Field: "content", BriefQuote: "Ansible is actively exploited.",
			Reason: "The source does not report active exploitation."},
	}}})
	brief := "title: Ansible vulnerabilities\naffected_products: [Ansible]\nseverity: medium\ncontent: Ansible is actively exploited.\n"
	result, err := checker.Check(context.Background(), title, "Ansible advisory.", brief)
	if err != nil {
		t.Fatal(err)
	}
	if result.Grounded || len(result.Issues) != 1 || result.Findings[0].Field != "content" {
		t.Fatalf("unrelated finding did not block: %+v", result)
	}
}
