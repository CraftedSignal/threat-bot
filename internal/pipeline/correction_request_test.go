package pipeline

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// correctionRun sends one written brief through the fact check, its correction
// and the publication checks. Only the model is scripted.
type correctionRun struct {
	checks, evidence, repairs int
	repairPrompt              string
	draft                     *storage.Draft
	publishes                 int
}

func runCorrection(t *testing.T, before, after string, report func(check int) groundingReport) correctionRun {
	t.Helper()
	db := mustOpenTestDB(t)
	defer db.Close()
	var run correctionRun
	client := referenceTestLLM{respond: func(_ context.Context, prompt, system string, _ *llm.Schema, out any) error {
		switch v := out.(type) {
		case *groundingReport:
			run.checks++
			*v = report(run.checks)
			return nil
		case *materialOmissionEvidenceReport:
			run.evidence++
			return llm.DecodeStructured(`{"evidence":[{"subject":"CVE-2026-160309","binding":"__quote__","source_quote":"CVE-2026-160309 needs administrator rights."}]}`, out)
		case *revisedBrief:
			run.repairs++
			run.repairPrompt = prompt
			return structuredFromText(after, out)
		default:
			return fmt.Errorf("unexpected model call %T: %s", out, system)
		}
	}}
	pub := &heldCorrectionTestPublisher{}
	p := New(Config{DB: db, LLMClient: client, Publisher: pub, AutoPublish: true, Logger: quietLogger(), MaxGroundingAttempts: 2})
	offlineCVELookups(p)
	item := scraper.RawItem{SourceID: "nvd:CVE-2026-160309", Source: "nvd", URL: "https://nvd.nist.gov/vuln/detail/CVE-2026-160309", Title: "Easypanel vulnerability CVE-2026-160309",
		Content: "Easypanel up to 2.32.0 has an OS command injection in /ws/serviceLogs through composeInternalService. Upgrade to Easypanel 2.32.2.", Enriched: true}
	state := processingCandidate{Item: item, BriefYAML: before, Score: 5, Confidence: 1,
		Extraction: &ExtractionResult{CVEs: []string{"CVE-2026-160309"}, AffectedVendors: []string{"Easypanel"}, AffectedProducts: []string{"Easypanel"}}}
	if err := p.processCandidate(context.Background(), p.processingInputKey(item), state); err != nil {
		t.Fatal(err)
	}
	for draft, err := range db.ActiveDraftsSince(storage.Draft{}.CreatedAt) {
		if err != nil {
			t.Fatal(err)
		}
		run.draft = draft
	}
	run.publishes = pub.publishes
	return run
}

// shelvedBrief is a real brief that the publication checks object to because it
// recommends nothing, and the same brief with the fix its source names.
func shelvedBrief(t *testing.T) (before, after string) {
	t.Helper()
	raw, err := os.ReadFile("testdata/held-correction/CVE-2026-160309-before.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if issues := ValidatePublicationConsistency(string(raw)); len(issues) != 1 || issues[0] != heldCorrectionResponseFinding {
		t.Fatalf("the fixture is held for another reason: %v", issues)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["content"] = publicationString(doc["content"]) + "\n\n## Recommendation\nUpgrade to Easypanel 2.32.2."
	doc["action_plan"] = easypanelHunt
	fixed, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw), string(fixed)
}

func noFindings(int) groundingReport { return groundingReport{} }

// The publication checks read a brief when everything else is done. What they
// objected to was never put to the writer: the finished brief was set aside for
// an editor, and nobody is told about that.
func TestPublicationFindingIsCorrectedBeforeTheDraftIsSetAside(t *testing.T) {
	before, after := shelvedBrief(t)
	run := runCorrection(t, before, after, noFindings)
	if run.draft == nil {
		t.Fatal("no draft was created")
	}
	if strings.Contains(run.draft.ValidationNotes, storage.EditorialHoldNotePrefix) || run.publishes != 1 {
		t.Fatalf("the brief was set aside without a correction: corrections=%d published=%d notes=%s", run.repairs, run.publishes, run.draft.ValidationNotes)
	}
	if run.repairs != 1 || run.checks != 2 {
		t.Fatalf("the correction must cost one request and one more check: corrections=%d checks=%d", run.repairs, run.checks)
	}
	if !strings.Contains(run.repairPrompt, "recommends no concrete step") || !strings.Contains(run.repairPrompt, "Invent no fix") {
		t.Fatalf("the writer was not told what is missing:\n%s", run.repairPrompt)
	}
}

// One correction is the whole budget: a brief that still recommends nothing is
// set aside as before.
func TestUncorrectedPublicationFindingIsSetAsideAfterOneCorrection(t *testing.T) {
	before, _ := shelvedBrief(t)
	run := runCorrection(t, before, before, noFindings)
	if run.draft == nil || !strings.Contains(run.draft.ValidationNotes, storage.EditorialHoldNotePrefix) || run.publishes != 0 {
		t.Fatalf("a brief without a recommendation was published: %+v", run)
	}
	if run.repairs != 1 || run.checks != 2 {
		t.Fatalf("the correction was repeated: corrections=%d checks=%d", run.repairs, run.checks)
	}
}

// A brief the checks accept costs nothing more than before.
func TestAcceptedBriefGetsNoCorrection(t *testing.T) {
	_, after := shelvedBrief(t)
	run := runCorrection(t, after, after, noFindings)
	if run.draft == nil || run.publishes != 1 || run.repairs != 0 || run.checks != 1 {
		t.Fatalf("an accepted brief was corrected or not published: %+v", run)
	}
}

// The checker says that a fact is missing, but cannot show it in the source,
// also when it is asked again. Such a brief was held and then closed for a
// review that nobody makes. The writer gets the remark once, as a hint; after
// that it no longer stands in the way.
func TestUnprovenOmissionIsAHintAndDoesNotHoldTheBrief(t *testing.T) {
	_, brief := shelvedBrief(t)
	run := runCorrection(t, brief, brief, func(int) groundingReport {
		return groundingReport{Issues: []groundingIssue{{Kind: groundingKindMaterialOmission, Field: "content", Subject: "CVE-2026-160309", SourceQuote: "administrators only", Reason: "The brief does not say that administrator rights are needed."}}}
	})
	if run.draft == nil || run.publishes != 1 {
		t.Fatalf("an omission without evidence kept the brief from being published: %+v", run)
	}
	if run.repairs != 1 || run.checks != 2 || run.evidence != 2 {
		t.Fatalf("the hint must cost one correction and one more check: corrections=%d checks=%d evidence requests=%d", run.repairs, run.checks, run.evidence)
	}
	if !strings.Contains(run.repairPrompt, "administrator rights are needed") || !strings.Contains(run.repairPrompt, "only if the source states it") {
		t.Fatalf("the writer did not get the remark as a hint:\n%s", run.repairPrompt)
	}
}

// A claim the source does not support still blocks, whatever else the check says.
func TestUnprovenOmissionDoesNotClearAnUnsupportedClaim(t *testing.T) {
	_, brief := shelvedBrief(t)
	run := runCorrection(t, brief, brief, func(int) groundingReport {
		return groundingReport{Issues: []groundingIssue{
			{Kind: groundingKindUnsupported, Field: "content", BriefQuote: "Upgrade to Easypanel 2.32.2.", Reason: "The source names no fixed release."},
			{Kind: groundingKindMaterialOmission, Field: "content", Subject: "CVE-2026-160309", SourceQuote: "administrators only", Reason: "The brief does not say that administrator rights are needed."},
		}}
	})
	if run.publishes != 0 {
		t.Fatalf("a brief with an unsupported claim was published: %+v", run)
	}
}
