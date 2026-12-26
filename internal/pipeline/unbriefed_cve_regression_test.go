package pipeline

import (
	"context"
	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"strings"
	"testing"
	"time"
)

func TestMultiSubjectDedupContinuesPastPartialTarget(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	for _, row := range []struct{ id, yaml string }{
		{"partial", "cves: [CVE-2099-8001]\n"},
		{"complete", recoveryBase + recoveryNarrative + "cves: [CVE-2099-8001, CVE-2099-8002]\n"},
	} {
		if err := db.CreateDraft(&storage.Draft{ID: row.id, Source: "cisa-kev", Status: storage.StatusApproved, BriefYAML: row.yaml, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if err := db.IndexContent(&storage.ContentIndexEntry{CVEID: "CVE-2099-8001", DraftID: row.id, Source: "cisa-kev", SourceID: row.id, SourceURLHash: SourceURLHashes("https://vendor.example/advisory")[0], CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	d := NewDeduplicator(db, quietLogger())
	item := scraper.RawItem{Source: "cisa-kev", SourceID: "new-multiple", URL: "https://vendor.example/advisory", Title: "CVE-2099-8001 and CVE-2099-8002", Content: "Two different flaws."}
	pre, _, preRows := d.CheckPreExtraction(item)
	post, postRows := d.CheckPostExtraction(item, &ExtractionResult{CVEs: []string{"CVE-2099-8001", "CVE-2099-8002"}})
	t.Logf("pre=%v entries=%v post=%v entries=%v", pre, preRows, post, postRows)
	if pre == DedupNew || post == DedupNew {
		t.Error("a live complete target must prevent another new multi-CVE draft")
	}
}
func TestPrimaryInterpretationPreservesVendorCorrectionFinding(t *testing.T) {
	v := NewCVEVerifier(nil, nil)
	v.cache[interpretedCVE] = &CVEMeta{Exists: true, Verification: CVEVerification{Status: "verified"}, CNAFacts: []cnaSourceFact{{CVEID: interpretedCVE, Product: "Widget", Kind: "affected", Text: interpretedAffected}}}
	source := (&Pipeline{cveVerifier: v}).verifiedPrimaryEvidence([]string{interpretedCVE}) + "\nOriginal source:\nVendor correction for CVE-2099-8001: Widget 2.x is unaffected; only Widget 3.x is affected."
	const quote = "Widget (>= 2.8.0, <= 2.14.21)"
	brief := "cves: [CVE-2099-8001]\naffected_products: ['" + quote + "']\ncontent: Widget has a flaw.\n"
	client := referenceTestLLM{respond: func(_ context.Context, _, _ string, _ *llm.Schema, out any) error {
		*out.(*groundingReport) = groundingReport{Issues: []groundingIssue{{Kind: groundingKindUnsupported, Field: "affected_products[0]", BriefQuote: quote, Reason: "The vendor correction explicitly says the quoted Widget 2.x range is unaffected; the CNA bound contradicts it and cannot be asserted without attribution."}}}
		return nil
	}}
	got, err := NewGroundingChecker(client).WithLogger(quietLogger()).Check(context.Background(), "CVE-2099-8001", source, brief)
	if err != nil {
		t.Fatal(err)
	}
	if got.Grounded {
		t.Error("contradictory source range finding was discarded")
	}
}
func TestAssessmentAttributionIncludesPrimaryEvidenceAndPrivileges(t *testing.T) {
	for _, item := range []scraper.RawItem{
		{Source: "nvd", Title: "CVE-2099-8001 remote access flaw", Content: "A local attacker with low privileges can trigger the vulnerability.", Metadata: map[string]string{"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
		{Source: "oss-security", Title: "CVE-2099-8001 Widget flaw", Content: "A flaw affects Widget."},
	} {
		primary := `CVE record description: An unauthenticated attacker can trigger the flaw. CVSS PR:L.`
		if !strings.Contains(recordAssessmentWritingGuidance(item, primary), "RECORD ASSESSMENT ATTRIBUTION:") {
			t.Errorf("generation lacks attribution for %s", item.Title)
		}
		if !strings.Contains(repairGuidance(item, primary), "RECORD ASSESSMENT ATTRIBUTION:") {
			t.Errorf("repair lacks attribution for %s", item.Title)
		}
	}
}
