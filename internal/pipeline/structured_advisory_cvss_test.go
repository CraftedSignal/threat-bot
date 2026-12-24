package pipeline

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// An NVD record carries one CVSS score per assessor. The facts block named
// only the highest, the primary CVE record named the CNA's, and whichever one
// the brief stated contradicted the other for the grounding checker.
func TestStructuredAdvisoryFactsAttributeNVDScoresToTheirAssessors(t *testing.T) {
	const assessments = "9.8 assessed by NVD (Primary)\n7.1 assessed by the CNA psirt@vendor.example (Secondary)"
	item := scraper.RawItem{
		Source: "nvd", SourceID: "nvd:CVE-2026-0003", URL: "https://nvd.nist.gov/vuln/detail/CVE-2026-0003",
		Content:  "Fixture overflow in Example Gateway\n\nCVSS v3.1 Base Score: 9.8",
		Metadata: map[string]string{"cve": "CVE-2026-0003", "cvss": "9.8", scraper.CVSSAssessmentsKey: assessments},
	}
	const attributed = "\n\n<structured_advisory_facts>\n" +
		"CVSS v3.1 base scores in the NVD record, one assessor per line:\n" +
		"- 9.8 assessed by NVD (Primary)\n" +
		"- 7.1 assessed by the CNA psirt@vendor.example (Secondary)\n" +
		"</structured_advisory_facts>"
	if got := structuredAdvisoryData(item); got != attributed {
		t.Errorf("facts = %q, want %q", got, attributed)
	}
	// The checker reads the same lines; the writing rule is no source material.
	if source := groundingSource(item); !strings.Contains(source, attributed) || strings.Contains(source, "name that assessor") {
		t.Errorf("grounding source = %q", source)
	}
	if got := structuredAdvisoryFacts(item); got != attributed+structuredAdvisoryInstruction+cvssAssessorInstruction {
		t.Errorf("generation facts = %q", got)
	}

	// The list is text, never a reference: as a source URL it would join every
	// CVE that one assessor scored into one brief.
	bare := scraper.RawItem{Source: item.Source, SourceID: item.SourceID, URL: item.URL, Content: item.Content,
		Metadata: map[string]string{"cve": "CVE-2026-0003", "cvss": "9.8"}}
	if got, want := sourceURLHashesForRawItem(item), sourceURLHashesForRawItem(bare); !slices.Equal(got, want) {
		t.Errorf("assessments added a source URL identity: %v, want %v", got, want)
	}
	// A record whose scores could not be attributed keeps its facts and its
	// prompt byte for byte, and so does a brief index entry of its text.
	const unattributed = "\n\n<structured_advisory_facts>\nCVSS score: 9.8\n</structured_advisory_facts>"
	if got := structuredAdvisoryData(bare); got != unattributed {
		t.Errorf("facts without assessors = %q, want %q", got, unattributed)
	}
	if got := structuredAdvisoryFacts(bare); got != unattributed+structuredAdvisoryInstruction {
		t.Errorf("generation facts without assessors = %q", got)
	}
	if NormalizeContentHash(item.Title, item.Content) != NormalizeContentHash(bare.Title, bare.Content) {
		t.Error("assessments changed the indexed text of the item")
	}
}

// The repair step rewrites the brief, so the writer's rule for the listed
// scores has to reach it: a repair that restates a score without its assessor
// brings back the contradiction the list was added to prevent. The ways this
// could go wrong: the rule is missing from the repair of a record that lists
// assessors, it reaches a record that lists none (the repair would be told
// about a list it cannot see, and that record's request would change for
// nothing), or it displaces the guidance an NVD repair already gets.
func TestRepairOfAttributedScoresIsToldTheAssessorRule(t *testing.T) {
	rule := strings.TrimSpace(cvssAssessorInstruction)
	// Every repair is told first how to treat source statements that differ.
	scope := differingStatementsRepair + "\n\n" + nvdAssemblyVersionConflictGuidance
	for _, tc := range []struct {
		name   string
		item   scraper.RawItem
		suffix string
	}{
		{"record that lists assessors", scraper.RawItem{Source: "nvd", Metadata: map[string]string{"cvss": "7.5", scraper.CVSSAssessmentsKey: "7.5 assessed by CISA-ADP (Secondary)"}}, scope + "\n\n" + rule},
		{"record without assessors", scraper.RawItem{Source: "nvd", Metadata: map[string]string{"cvss": "7.5"}}, scope},
		{"assessors on a source without a facts block", scraper.RawItem{Source: "research", Metadata: map[string]string{scraper.CVSSAssessmentsKey: "7.5 assessed by CISA-ADP (Secondary)"}}, exploitationStatesDefinition + differingStatementsRepair},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var request string
			checker := NewGroundingChecker(referenceTestLLM{respond: func(_ context.Context, prompt, _ string, _ *llm.Schema, out any) error {
				request = prompt
				return structuredFromText(validWindowsPathBriefYAML, out)
			}})
			if _, err := checker.repair(context.Background(), "t", groundingSource(tc.item), validWindowsPathBriefYAML, []string{"content: unsupported"}, repairGuidance(tc.item)); err != nil {
				t.Fatal(err)
			}
			if !strings.HasSuffix(request, tc.suffix) {
				t.Errorf("repair request ends with %q, want %q", request[max(0, len(request)-len(tc.suffix)-40):], tc.suffix)
			}
			if listed := strings.Contains(request, "one assessor per line"); listed != strings.Contains(request, rule) {
				t.Errorf("assessors listed = %v, rule given = %v", listed, !listed)
			}
		})
	}
}
