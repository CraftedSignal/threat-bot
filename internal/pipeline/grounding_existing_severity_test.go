package pipeline

import (
	"context"
	"strings"
	"testing"
)

const (
	ratedTitle = "[NEU] [mittel] PJSIP: Mehrere Schwachstellen"
	ratedBody  = "PJSIP 2.14 hat einen CVSS Base Score von 9.8. Siehe auch [hoch] PJSIP: Schwachstelle ermöglicht Codeausführung."
	ratedBrief = "title: PJSIP vulnerabilities\naffected_products: [PJSIP]\nseverity: medium\n"
)

func checkRatedAdvisory(t *testing.T, title, brief string, issues ...groundingIssue) *GroundingResult {
	t.Helper()
	checker := NewGroundingChecker(scriptedGroundingLLM{report: groundingReport{Issues: issues}})
	result, err := checker.Check(context.Background(), title, ratedBody, brief)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func ratingOmission(field, quote, reason string) groundingIssue {
	return groundingIssue{Kind: groundingKindMaterialOmission, Field: field, Subject: "PJSIP", SourceQuote: quote, Reason: reason}
}

// The checker can report the title's CERT-Bund rating as missing from a brief
// whose severity carries it. Such a finding is recognised by what it is, an
// omission on the severity field whose cited passage states the rating the
// brief has, and not by how its reason is worded.
func TestGroundingDropsRatingOmissionTheBriefAlreadyCarries(t *testing.T) {
	for _, reason := range []string{
		"The source explicitly classifies the vulnerability severity as 'mittel' (medium), but this information is absent from the brief.",
		"The brief fails to record the 'mittel' (medium) severity level explicitly stated in the source documentation.",
		"Rating not carried over.",
	} {
		if result := checkRatedAdvisory(t, ratedTitle, ratedBrief, ratingOmission("severity", ratedTitle, reason)); !result.Grounded {
			t.Errorf("%q: the rating the brief carries was reported missing: %v", reason, result.Issues)
		}
	}
}

// Everything else keeps its publication gate: a brief that does not carry the
// title's rating, a finding on another field whatever its wording, and a
// severity finding that cites anything but the passage stating that rating.
func TestGroundingKeepsOtherOmissionsOnRatedAdvisories(t *testing.T) {
	const ratingReason = "The source explicitly classifies the vulnerability as 'mittel' (medium), but this information is missing from the brief."
	const unrated = "[NEU] PJSIP: Mehrere Schwachstellen"
	const twice = "[mittel] [hoch] PJSIP: Mehrere Schwachstellen"
	for _, tc := range []struct {
		name, title, brief string
		issue              groundingIssue
	}{
		{"brief carries another rating", ratedTitle, strings.Replace(ratedBrief, "medium", "high", 1), ratingOmission("severity", ratedTitle, ratingReason)},
		{"brief carries no rating", ratedTitle, "title: PJSIP vulnerabilities\naffected_products: [PJSIP]\n", ratingOmission("severity", ratedTitle, ratingReason)},
		{"finding on another field", ratedTitle, ratedBrief, ratingOmission("affected_products", ratedTitle, ratingReason)},
		{"cited passage states no rating", ratedTitle, ratedBrief, ratingOmission("severity", "PJSIP 2.14 hat einen CVSS Base Score von 9.8.", "The brief does not report the CVSS base score of 9.8.")},
		{"cited passage states another rating", ratedTitle, ratedBrief, ratingOmission("severity", "Siehe auch [hoch] PJSIP: Schwachstelle ermöglicht Codeausführung.", ratingReason)},
		{"title states no rating", unrated, ratedBrief, ratingOmission("severity", unrated, ratingReason)},
		{"title states two ratings", twice, ratedBrief, ratingOmission("severity", twice, ratingReason)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := checkRatedAdvisory(t, tc.title, tc.brief, tc.issue)
			if result.Grounded || len(result.Findings) != 1 || result.Findings[0].Field != tc.issue.Field {
				t.Fatalf("finding did not block: %+v", result)
			}
		})
	}
}

func TestGroundingKeepsUnrelatedFindingWithSatisfiedRating(t *testing.T) {
	brief := ratedBrief + "content: PJSIP is actively exploited.\n"
	result := checkRatedAdvisory(t, ratedTitle, brief,
		ratingOmission("severity", ratedTitle, "The source explicitly classifies the vulnerability as 'mittel' (medium), but this information is missing from the brief."),
		groundingIssue{Kind: groundingKindUnsupported, Field: "content", BriefQuote: "PJSIP is actively exploited.", Reason: "The source does not report active exploitation."})
	if result.Grounded || len(result.Issues) != 1 || result.Findings[0].Field != "content" {
		t.Fatalf("unrelated finding did not block: %+v", result)
	}
}
