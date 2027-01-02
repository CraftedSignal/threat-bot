package pipeline

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// correctionRun sends one written brief through the fact check, its correction
// and the publication checks. Only the model is scripted.
type correctionRun struct {
	checks, evidence, repairs, reviews int
	repairPrompt                       string
	draft                              *storage.Draft
	publishes                          int
	quarantined                        string
}

// correctionScript answers the calls of a run. What is nil answers as a model
// does that finds nothing wrong.
type correctionScript struct {
	check  func(check int) (groundingReport, error)
	repair func(repair int) (string, error)
	review func() groundingReport // the second opinion, if there is one
	// between is what happens before the candidate is visited again.
	between func(state *processingCandidate)
	// record is the CVE record as each visit finds it, nil if it does not answer.
	record func(visit int) *CVEMeta
}

func runCorrection(t *testing.T, before, after string, report func(check int) groundingReport) correctionRun {
	t.Helper()
	return runCorrectionScript(t, before, correctionScript{
		check:  func(check int) (groundingReport, error) { return report(check), nil },
		repair: func(int) (string, error) { return after, nil },
	})
}

func runCorrectionScript(t *testing.T, before string, script correctionScript) correctionRun {
	t.Helper()
	db := mustOpenTestDB(t)
	defer db.Close()
	var run correctionRun
	client := referenceTestLLM{respond: func(_ context.Context, prompt, system string, _ *llm.Schema, out any) error {
		switch v := out.(type) {
		case *groundingReport:
			run.checks++
			var err error
			*v, err = script.check(run.checks)
			return err
		case *materialOmissionEvidenceReport:
			run.evidence++
			return llm.DecodeStructured(`{"evidence":[{"subject":"CVE-2026-160309","binding":"__quote__","source_quote":"CVE-2026-160309 needs administrator rights."}]}`, out)
		case *revisedBrief:
			run.repairs++
			run.repairPrompt = prompt
			after, err := script.repair(run.repairs)
			if err != nil {
				return err
			}
			return structuredFromText(after, out)
		default:
			return fmt.Errorf("unexpected model call %T: %s", out, system)
		}
	}}
	pub := &heldCorrectionTestPublisher{}
	cfg := Config{DB: db, LLMClient: client, Publisher: pub, AutoPublish: true, Logger: quietLogger(), MaxGroundingAttempts: 2, RetryBackoff: -time.Second}
	if script.review != nil {
		cfg.GroundingReviewLLMClient = referenceTestLLM{respond: func(_ context.Context, _, _ string, _ *llm.Schema, out any) error {
			switch v := out.(type) {
			case *groundingReport:
				run.reviews++
				*v = script.review()
				return nil
			case *materialOmissionEvidenceReport:
				return errors.New("the second opinion gave no evidence")
			}
			return fmt.Errorf("unexpected review call %T", out)
		}}
	}
	p := New(cfg)
	offlineCVELookups(p)
	item := scraper.RawItem{SourceID: "nvd:CVE-2026-160309", Source: "nvd", URL: "https://nvd.nist.gov/vuln/detail/CVE-2026-160309", Title: "Easypanel vulnerability CVE-2026-160309",
		Content: "Easypanel up to 2.32.0 has an OS command injection in /ws/serviceLogs through composeInternalService. Upgrade to Easypanel 2.32.2.", Enriched: true}
	state := processingCandidate{Item: item, BriefYAML: before, Score: 5, Confidence: 1,
		Extraction: &ExtractionResult{CVEs: []string{"CVE-2026-160309"}, AffectedVendors: []string{"Easypanel"}, AffectedProducts: []string{"Easypanel"}}}
	key := p.processingInputKey(item)
	for visit := 1; ; visit++ {
		if script.record != nil {
			delete(p.cveVerifier.cache, "CVE-2026-160309")
			if record := script.record(visit); record != nil {
				p.cveVerifier.cache["CVE-2026-160309"] = record
			}
		}
		err := p.processCandidate(context.Background(), key, state)
		cp, cpErr := db.GetProcessingCheckpoint(item.SourceID)
		if cpErr != nil {
			t.Fatal(cpErr)
		}
		if err == nil || cp == nil || visit == 4 {
			if err != nil {
				t.Logf("visit %d: %v", visit, err)
			}
			break
		}
		state = processingCandidate{}
		if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
			t.Fatal(err)
		}
		if script.between != nil {
			script.between(&state)
		}
	}
	reason, _, err := db.PipelineQuarantineReason(item.SourceID)
	if err != nil {
		t.Fatal(err)
	}
	run.quarantined = reason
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

func answers(reports ...groundingReport) func(int) (groundingReport, error) {
	return func(check int) (groundingReport, error) { return reports[min(check, len(reports))-1], nil }
}

var unprovenOmission = groundingReport{Issues: []groundingIssue{{Kind: groundingKindMaterialOmission, Field: "content", Subject: "CVE-2026-160309", SourceQuote: "administrators only", Reason: "The brief does not say that administrator rights are needed."}}}

// The fact check had accepted the brief. A correction that it did not call for
// must not cost the brief when it comes to nothing.
func TestAcceptedBriefSurvivesACorrectionThatComesToNothing(t *testing.T) {
	before, after := shelvedBrief(t)
	noSummary := strings.Replace(after, "summary:", "summarised:", 1)
	invented := groundingReport{Issues: []groundingIssue{{Kind: groundingKindUnsupported, Field: "content", BriefQuote: "Upgrade to Easypanel 2.32.2.", Reason: "The source names no fixed release."}}}
	unavailable := errors.New("503 service unavailable")
	nothing := groundingReport{}
	for name, script := range map[string]correctionScript{
		"the corrected brief is malformed": {check: answers(nothing), repair: func(int) (string, error) { return noSummary, nil }},
		"nobody makes the correction":      {check: answers(nothing), repair: func(int) (string, error) { return "", unavailable }},
		"the correction invents a fix":     {check: answers(nothing, invented), repair: func(int) (string, error) { return after, nil }},
		"the second opinion refuses it":    {check: answers(nothing, invented), repair: func(int) (string, error) { return after, nil }, review: func() groundingReport { return invented }},
		"nobody checks the correction":     {check: unansweredRecheck(nothing), repair: func(int) (string, error) { return after, nil }},
	} {
		t.Run(name, func(t *testing.T) {
			run := runCorrectionScript(t, before, script)
			if run.draft == nil || run.quarantined != "" {
				t.Fatalf("the accepted brief is lost: quarantine=%q %+v", run.quarantined, run)
			}
			if run.publishes != 0 || !strings.Contains(run.draft.ValidationNotes, storage.EditorialHoldNotePrefix) {
				t.Fatalf("a brief without a recommendation was published: %s", run.draft.ValidationNotes)
			}
			if strings.Contains(run.draft.BriefYAML, "Upgrade to Easypanel 2.32.2") {
				t.Fatalf("text that failed its check was kept:\n%s", run.draft.BriefYAML)
			}
		})
	}
}

// With only a hint to follow, the brief is ready as it is.
func TestBriefIsPublishedWhenTheHintLeadsNowhere(t *testing.T) {
	_, brief := shelvedBrief(t)
	run := runCorrectionScript(t, brief, correctionScript{check: answers(unprovenOmission), repair: func(int) (string, error) {
		return strings.Replace(brief, "summary:", "summarised:", 1), nil
	}})
	if run.draft == nil || run.publishes != 1 {
		t.Fatalf("a brief the fact check accepted was not published: %+v", run)
	}
}

// An omission the first model cannot show left the whole answer in doubt, and
// the second opinion read the brief. It still does, and its word counts.
func TestSecondOpinionReadsABriefWithAnUnprovenOmission(t *testing.T) {
	_, brief := shelvedBrief(t)
	same := func(int) (string, error) { return brief, nil }
	run := runCorrectionScript(t, brief, correctionScript{check: answers(unprovenOmission), repair: same, review: noFindingsReview})
	if run.reviews != 1 || run.repairs != 0 || run.publishes != 1 {
		t.Fatalf("want one second opinion that clears the brief: %+v", run)
	}
	unsupported := groundingReport{Issues: []groundingIssue{{Kind: groundingKindUnsupported, Field: "content", BriefQuote: "Upgrade to Easypanel 2.32.2.", Reason: "The source names no fixed release."}}}
	run = runCorrectionScript(t, brief, correctionScript{check: answers(unprovenOmission), repair: same, review: func() groundingReport { return unsupported }})
	if run.reviews == 0 || run.publishes != 0 {
		t.Fatalf("a claim that only the second opinion refused was published: %+v", run)
	}
}

func noFindingsReview() groundingReport { return groundingReport{} }

// The hint carries the model's own words, which change from answer to answer.
func TestRewordedHintBuysNoSecondCorrection(t *testing.T) {
	_, brief := shelvedBrief(t)
	checked := &GroundingResult{Grounded: true, Unproven: []string{"hint, reworded"}}
	if got := withCorrectionRequests(checked, brief, []string{groundingIssueIdentity("hint")}); !got.Grounded {
		t.Fatalf("a brief that was corrected once goes back to the writer: %v", got.Issues)
	}
}

// A correction without a summary cannot be stored, whatever its check says.
func TestMalformedCorrectionIsNotChecked(t *testing.T) {
	_, brief := shelvedBrief(t)
	unsupported := groundingReport{Issues: []groundingIssue{{Kind: groundingKindUnsupported, Field: "content", BriefQuote: "Upgrade to Easypanel 2.32.2.", Reason: "The source names no fixed release."}}}
	run := runCorrectionScript(t, brief, correctionScript{check: answers(unsupported, groundingReport{}), repair: func(int) (string, error) {
		return strings.Replace(brief, "summary:", "summarised:", 1), nil
	}})
	if run.checks != 1 || run.publishes != 0 || !strings.Contains(run.quarantined, "summary") {
		t.Fatalf("want it refused before the recheck: %+v", run)
	}
}

// unansweredRecheck accepts the written brief. The checks after that fail until
// one answers with the last report, if there is one.
func unansweredRecheck(accepted groundingReport, later ...groundingReport) func(int) (groundingReport, error) {
	return func(check int) (groundingReport, error) {
		switch {
		case check == 1:
			return accepted, nil
		case check == 2 || len(later) == 0:
			return groundingReport{}, errors.New("503 service unavailable")
		}
		return later[0], nil
	}
}

var unsupportedFix = groundingReport{Issues: []groundingIssue{{Kind: groundingKindUnsupported, Field: "content", BriefQuote: "Upgrade to Easypanel 2.32.2.", Reason: "The source names no fixed release."}}}

// The latest check counts. What it refuses does not become right because an
// earlier check had let it pass.
func TestBriefIsNotKeptWhenTheLatestCheckRefusesWhatItSays(t *testing.T) {
	_, brief := shelvedBrief(t)
	same := func(int) (string, error) { return brief, nil }
	missing := groundingReport{Issues: []groundingIssue{{Kind: groundingKindMaterialOmission, Field: "content", Subject: "Easypanel",
		SourceQuote: "Easypanel up to 2.32.0 has an OS command injection in /ws/serviceLogs through composeInternalService.", Reason: "The brief does not name the vulnerable endpoint."}}}
	for name, script := range map[string]correctionScript{
		"a claim of the accepted brief":                      {check: answers(unprovenOmission, unsupportedFix), repair: same},
		"the same, by the check after an unanswered recheck": {check: unansweredRecheck(unprovenOmission, unsupportedFix), repair: same},
		"a fact that it leaves out, too":                     {check: answers(unprovenOmission, missing), repair: same},
	} {
		t.Run(name, func(t *testing.T) {
			if run := runCorrectionScript(t, brief, script); run.publishes != 0 || run.draft != nil {
				t.Fatalf("a brief that the latest check refused was kept: %+v", run)
			}
		})
	}
}

// The accepted brief was checked against what the source said then.
func TestBriefIsNotKeptWhenItsEvidenceHasChanged(t *testing.T) {
	before, after := shelvedBrief(t)
	run := runCorrectionScript(t, before, correctionScript{
		check:   unansweredRecheck(groundingReport{}, unsupportedFix),
		repair:  func(int) (string, error) { return after, nil },
		between: func(state *processingCandidate) { state.Item.Content += " Only administrators can reach it." },
	})
	if run.draft != nil {
		t.Fatalf("a brief was kept that nobody checked against the new evidence: %+v", run)
	}
}

// A CVE record that does not answer right now is not changed evidence. One that
// answers with something else is.
func TestAcceptedBriefOutlivesAnOutageOfTheCVERecord(t *testing.T) {
	_, brief := shelvedBrief(t)
	first := func() *CVEMeta {
		return verifiedAssemblyMeta("CVE-2026-160309", "Easypanel", "Upgrade to Easypanel 2.32.2.")
	}
	for name, c := range map[string]struct {
		later     *CVEMeta
		published int
	}{
		"no answer":      {nil, 1},
		"the same again": {first(), 1},
		"another record": {verifiedAssemblyMeta("CVE-2026-160309", "Easypanel", "Upgrade to Easypanel 2.33.0."), 0},
	} {
		t.Run(name, func(t *testing.T) {
			run := runCorrectionScript(t, brief, correctionScript{
				check:  answers(unprovenOmission),
				repair: func(int) (string, error) { return "", errors.New("503 service unavailable") },
				record: func(visit int) *CVEMeta {
					if visit == 1 {
						return first()
					}
					return c.later
				},
			})
			if run.publishes != c.published {
				t.Fatalf("published %d times, want %d: %+v", run.publishes, c.published, run)
			}
		})
	}
}

// A correction that words a claim differently does not make it a new one. What
// the check refuses then is what the accepted brief says, too.
func TestBriefIsNotKeptWhenTheRefusedClaimWasOnlyReworded(t *testing.T) {
	const claim = "Upgrade to Easypanel 2.32.2."
	_, brief := shelvedBrief(t)
	for _, reworded := range []string{"Update to Easypanel release 2.32.2.", "Upgrade to Easypanel 2.32.2 or any later release.", "Upgrade to Easypanel 2.32.21."} {
		t.Run(reworded, func(t *testing.T) {
			corrected := strings.ReplaceAll(brief, claim, reworded)
			if corrected == brief {
				t.Fatal("the fixture does not hold the claim")
			}
			refused := groundingReport{Issues: []groundingIssue{{Kind: groundingKindUnsupported, Field: "content", BriefQuote: reworded, Reason: "The source names no fixed release."}}}
			run := runCorrectionScript(t, brief, correctionScript{check: answers(unprovenOmission, refused), repair: func(int) (string, error) { return corrected, nil }})
			if run.publishes != 0 || run.draft != nil {
				t.Fatalf("a claim that the latest check refused was published in its older wording: %+v", run)
			}
		})
	}
}

func TestCorrectionKeepsEveryClaimOnlyIfItAddsText(t *testing.T) {
	brief := func(product, content string) string {
		return "title: Easypanel flaw\naffected_products:\n  - " + product + "\ncontent: |\n  ## Impact\n  " + content + "\n"
	}
	before := brief("Easypanel", "Attackers can run commands. Easypanel 2.32.0 is affected.")
	for after, want := range map[string]bool{
		before: true,
		brief("Easypanel\n  - Easypanel Agent", "Attackers can run commands. They need an account. Easypanel 2.32.0 is affected."):   true,
		brief("Easypanel", "Attackers can run commands. Easypanel 2.32.0 is affected.\n\n  ## Recommendation\n  - Restrict access."): true,
		brief("Easypanel", "Attackers can run commands as root. Easypanel 2.32.0 is affected."):                                      false,
		brief("Easypanel", "Attackers can run commands. Easypanel 2.32.01 is affected."):                                             false,
		brief("Easypanel", "Easypanel 2.32.0 is affected."):                                                                          false,
		brief("Easypanel Agent", "Attackers can run commands. Easypanel 2.32.0 is affected."):                                        false,
	} {
		if got := keepsEveryClaim(before, after, ""); got != want {
			t.Errorf("keepsEveryClaim = %t, want %t for:\n%s", got, want, after)
		}
	}
	// The same words in another place say something else.
	for name, c := range map[string][2]string{
		"two releases swapped":    {"content: |\n  ## Affected\n  Release 1.0.\n  ## Fixed\n  Release 2.0.\n", "content: |\n  ## Affected\n  Release 2.0.\n  ## Fixed\n  Release 1.0.\n"},
		"one of two dropped":      {"content: |\n  ## Linux\n  Upgrade now.\n  ## Windows\n  Upgrade now.\n", "content: |\n  ## Linux\n  Upgrade now.\n  ## Windows\n"},
		"two techniques swapped":  {"ttps:\n  - {technique: T1190, evidence: A request.}\n  - {technique: T1059, evidence: A shell.}\n", "ttps:\n  - {technique: T1059, evidence: A request.}\n  - {technique: T1190, evidence: A shell.}\n"},
		"a number changed":        {"action_plan: {within_days: 1}\n", "action_plan: {within_days: 30}\n"},
		"two instructions traded": {"action_plan: {do: Patch, avoid: Restart}\n", "action_plan: {do: Restart, avoid: Patch}\n"},
	} {
		if keepsEveryClaim("title: Easypanel flaw\n"+c[0], "title: Easypanel flaw\n"+c[1], "") {
			t.Errorf("%s: counted as unchanged", name)
		}
	}
}
