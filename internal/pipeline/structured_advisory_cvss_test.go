package pipeline

import (
	"slices"
	"strings"
	"testing"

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
