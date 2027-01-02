package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestOmissionResolverFailureDetails(t *testing.T) {
	text := "Example Harbor is fixed in 2.4."
	var facts []string
	for _, id := range []string{"CVE-2099-4001", "CVE-2099-4002"} {
		raw, _ := json.Marshal(cnaSourceFact{CVEID: id, Product: "Example Harbor", Kind: "solution", Text: text})
		facts = append(facts, string(raw))
	}
	brief := syntheticIncompleteBrief + "summary: Covers CVE-2099-4001 and CVE-2099-4002.\n"
	cases := []struct {
		name                         string
		issue                        groundingIssue
		source, brief, code, message string
		refs                         []scopedGroundingEvidence
	}{
		{name: "unknown ref", issue: groundingIssue{Subject: "Example Harbor", SourceEvidenceID: "unknown"}, brief: brief, code: "unknown_reference", message: "material omission has an unknown source evidence reference"},
		{name: "wrong ref target", issue: groundingIssue{Subject: "Example Harbor", SourceEvidenceID: "known"}, brief: brief, refs: []scopedGroundingEvidence{{ID: "known", Subjects: []string{"Other"}}}, code: "reference_not_bound", message: "material omission reference does not bind its selected target"},
		{name: "empty quote", issue: groundingIssue{Subject: "Example Harbor"}, brief: brief, code: "missing_or_overlong_quote_or_subject", message: "material omission requires a verbatim source quote with its target subject"},
		{name: "overlong quote", issue: groundingIssue{Subject: "Example Harbor", SourceQuote: strings.Repeat("a", 4001)}, brief: brief, code: "missing_or_overlong_quote_or_subject", message: "material omission requires a verbatim source quote with its target subject"},
		{name: "unknown subject", issue: groundingIssue{Subject: "Other", SourceQuote: text}, source: text, brief: brief, code: "subject_not_target", message: "material omission subject does not match the brief target"},
		{name: "unverified quote", issue: groundingIssue{Subject: "Example Harbor", SourceQuote: "Example Harbor invented evidence"}, source: text, brief: brief, code: "quote_not_scoped_or_verbatim", message: "material omission requires a verbatim source quote with its target subject"},
		{name: "foreign cve", issue: groundingIssue{Subject: "Example Harbor", SourceQuote: "Example Harbor CVE-2099-4999 is fixed."}, source: "Example Harbor CVE-2099-4999 is fixed.", brief: brief, code: "quote_other_cve", message: "material omission quote belongs to another CVE"},
		{name: "ambiguous", issue: groundingIssue{Subject: "Example Harbor", SourceQuote: text}, source: strings.Join(facts, "\n"), brief: brief, code: "ambiguous_scoped_quote", message: "material omission decoded quote matches multiple scoped primary records; select a scoped source evidence reference"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := resolveMaterialOmission(tc.issue, tc.source, tc.brief, tc.refs)
			var detail interface{ EvidenceFailureCode() string }
			if !errors.As(err, &detail) || detail.EvidenceFailureCode() != tc.code || err.Error() != tc.message {
				t.Fatalf("error=%v detail=%v, want %s", err, detail, tc.code)
			}
		})
	}
}

func TestOmissionFailureDetailReachesTheLog(t *testing.T) {
	client := &evidenceRepairLLM{report: groundingReport{Issues: []groundingIssue{{Kind: groundingKindMaterialOmission, Field: "content", Subject: "Example Harbor", SourceQuote: "not in the source", Reason: "Missing the fixed release."}}}, answer: `{"evidence":[{"subject":"Example Harbor","source_quote":"Example Harbor is fixed in 9.9."}]}`}
	var logs bytes.Buffer
	result, err := NewGroundingChecker(client).WithLogger(slog.New(slog.NewJSONHandler(&logs, nil))).Check(context.Background(), "Example Harbor", syntheticCompletenessSource, syntheticIncompleteBrief)
	if err != nil || len(result.Unproven) != 1 || client.calls != 2 {
		t.Fatalf("unexpected result=%+v err=%v calls=%d", result, err, client.calls)
	}
	if !strings.Contains(logs.String(), `"failure_detail":"quote_not_scoped_or_verbatim"`) {
		t.Fatalf("the log does not say what is wrong with the evidence: %s", logs.String())
	}
	if (&omissionEvidenceContractError{Subcode: "text of a model"}).EvidenceDetailCode() != "unknown" {
		t.Fatal("an unknown code reached the log")
	}
}
