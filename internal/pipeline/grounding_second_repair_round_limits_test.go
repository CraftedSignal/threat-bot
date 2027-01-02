package pipeline

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"gopkg.in/yaml.v3"
)

const fourthFinding = "the affected build is not in the source"

// offlineCVELookups keeps a test of a CVE brief from asking NVD or the CVE
// Program about its made-up identifier.
func offlineCVELookups(p *Pipeline) {
	p.cveVerifier.client = &http.Client{Transport: &mockNVDTransport{handler: func(*http.Request) (*http.Response, error) {
		return nil, errors.New("offline in test")
	}}}
}

func retainedCandidate(t *testing.T, p *Pipeline, item scraper.RawItem) processingCandidate {
	t.Helper()
	cp, err := p.db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("candidate was not retained: %+v %v", cp, err)
	}
	var state processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		t.Fatal(err)
	}
	return state
}

// The rules of a retained brief went through rule repair before its first
// check. The second round pays for one repair and one re-check, not for rule
// repair again.
func TestSecondRepairRoundBuysNoRuleRepair(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	// A valid rule the Sigma parser warns about and the model cannot improve.
	warned := []writtenMatch{{Selection: "selection", Field: "Image", Modifier: "endswith", Values: []string{"/mkpassdb"}}, {Selection: "selection", Field: "CommandLine", Values: []string{"-dump"}}}
	script := &secondRoundScript{t: t, brief: secondRoundBrief, detection: "selection:\n  Image|endswith: /mkpassdb\n  CommandLine: -dump\ncondition: selection\n", checks: [][]string{{firstCheckFinding}, {recheckFinding}, nil}}
	pipe := New(Config{DB: db, RulesLLMClient: pathRule{matches: warned, repair: script.client()}, LLMClient: script.client(), QualityThreshold: 3, MaxGroundingAttempts: 2, RetryBackoff: -time.Second, Logger: quietLogger()})
	item := secondRoundItem("kev:second-round-rules")

	if err := pipe.Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(script.stages, "rule_repair") {
		t.Fatalf("fixture: the first round bought no rule repair: %v", script.stages)
	}
	firstRound := len(script.stages)
	if err := pipe.Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	if got := script.stages[firstRound:]; !slices.Equal(got, []string{"grounding_repair", "grounding_recheck"}) {
		t.Fatalf("second round calls = %v, want one repair and one re-check", got)
	}
	if drafts := pipe.Decisions(time.Hour).Drafts; drafts != 1 {
		t.Fatalf("drafts = %d, want the repaired brief saved as 1 draft", drafts)
	}
}

// A repair removes the only product a CVE brief names when the check disputes
// it. Preparing that brief for another round would restore the rejected product
// from the extraction, or drop the candidate as a generic CVE brief with no
// quarantine row. It keeps the earlier outcome instead: quarantine when its
// retry comes due.
func TestRetainedBriefWithoutAffectedProductKeepsEarlierOutcome(t *testing.T) {
	for name, extraction := range map[string]*ExtractionResult{
		"the extraction still names the product": {AffectedProducts: []string{"Widget"}},
		"no source names a product":              nil,
	} {
		t.Run(name, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			withCVE := strings.Replace(secondRoundBrief, "title: Windows Path Detection", "title: CVE-2026-1234 Windows Path Detection", 1)
			script := &secondRoundScript{t: t, brief: withCVE + "affected_products: [Widget]\n", repaired: withCVE, checks: [][]string{{"affected_products: the source names no product"}, {recheckFinding}}}
			pipe := New(Config{DB: db, LLMClient: script.client(), MaxGroundingAttempts: 2, RetryBackoff: -time.Second, Logger: quietLogger()})
			offlineCVELookups(pipe)
			item := scraper.RawItem{SourceID: "kev:second-round-no-product", Source: "cisa-kev", URL: "https://vendor.example/advisory", Title: "Advisory for CVE-2026-1234", Content: strings.Repeat("Confirmed vendor notice about CVE-2026-1234. ", 30), Enriched: true}
			key := pipe.processingInputKey(item)

			if err := pipe.processCandidate(context.Background(), key, processingCandidate{Item: item, Extraction: extraction, BriefYAML: script.brief, Score: 5, Confidence: 1}); err != nil {
				t.Fatal(err)
			}
			state := retainedCandidate(t, pipe, item)
			if strings.Contains(state.BriefYAML, "Widget") || len(state.Issues) != 1 {
				t.Fatalf("fixture: want a retained brief without its product and one finding, got issues %v and brief:\n%s", state.Issues, state.BriefYAML)
			}
			firstRound := len(script.stages)

			if err := pipe.processCandidate(context.Background(), key, state); err != nil {
				t.Fatal(err)
			}
			reason, quarantined, err := db.PipelineQuarantineReason(item.SourceID)
			if err != nil || !quarantined || !strings.Contains(reason, recheckFinding) {
				t.Fatalf("retained brief without a product not quarantined with its finding: quarantined=%v reason=%q err=%v", quarantined, reason, err)
			}
			if got := script.stages[firstRound:]; len(got) != 0 {
				t.Fatalf("retained brief without a product bought %v", got)
			}
		})
	}
}

// A retained candidate that waits for a fresh check after an evidence
// correction is outside the second round: it keeps the earlier outcome for the
// findings it still holds.
func TestRetainedCandidateAwaitingStaleEvidenceRecheckKeepsEarlierOutcome(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := sploitusPoCItem()
	item.Enriched = true
	const cve = "CVE-2024-38355"
	brief := strings.Replace(secondRoundBrief, "title: Windows Path Detection", "title: "+cve+" Windows Path Detection", 1) + "\naffected_products: [Example]\nhas_poc: true\n"
	stalePoC := fmt.Sprintf("exploitation_evidence: missing source-supported fact for %[1]s: The brief fails to document that a public proof-of-concept (PoC) exploit exists for this vulnerability, which is substantiated by multiple sections of the provided source evidence. (source: A public exploit or PoC has been published on Sploitus for **%[1]s**.)", cve)
	other := "summary: " + recheckFinding
	history, _ := trackGroundingIssueCycle(nil, []string{stalePoC, other})
	repaired, _ := trackGroundingIssueCycle(nil, []string{"content: " + firstCheckFinding})
	script := &secondRoundScript{t: t, brief: brief}
	pipe := New(Config{DB: db, LLMClient: script.client(), MaxGroundingAttempts: 2, RetryBackoff: -time.Second, Logger: quietLogger()})
	offlineCVELookups(pipe)
	if _, err := db.RecordGroundingAttempt(item.SourceID); err != nil {
		t.Fatal(err)
	}
	state := processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1, Issues: []string{stalePoC, other}, GroundingFindingPolicy: groundingFindingPolicyVersion, GroundingIssueHistory: history, GroundingRepairedIssues: repaired, GroundingAttemptCount: 1, GroundingRecheckFailed: true}
	if probe := state; !removeStaleSploitusPoCOmission(&probe) || len(probe.Issues) != 1 {
		t.Fatalf("fixture: the stale finding was not recognized: %v", probe.Issues)
	}

	if err := pipe.processCandidate(context.Background(), pipe.processingInputKey(item), state); err != nil {
		t.Fatal(err)
	}
	reason, quarantined, err := db.PipelineQuarantineReason(item.SourceID)
	if err != nil || !quarantined || !strings.Contains(reason, recheckFinding) {
		t.Fatalf("candidate not quarantined with the finding it still holds: quarantined=%v reason=%q err=%v", quarantined, reason, err)
	}
	if len(script.stages) != 0 {
		t.Fatalf("candidate bought %v", script.stages)
	}
}

// A re-check that raises a new finding next to one that survived its repair
// ends in quarantine: the survivor has already resisted a repair.
func TestRecheckWithSurvivingAndNewFindingIsQuarantined(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	script := &secondRoundScript{t: t, brief: secondRoundBrief, checks: [][]string{{firstCheckFinding}, {firstCheckFinding, recheckFinding}}}
	pipe := New(Config{DB: db, LLMClient: script.client(), QualityThreshold: 3, MaxGroundingAttempts: 5, RetryBackoff: -time.Second, Logger: quietLogger()})
	item := secondRoundItem("kev:second-round-mixed")

	for round := 1; round <= 2; round++ {
		if err := pipe.Process(context.Background(), []scraper.RawItem{item}); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
	if _, quarantined, err := db.PipelineQuarantineReason(item.SourceID); err != nil || !quarantined {
		t.Fatalf("surviving finding not quarantined: quarantined=%v err=%v", quarantined, err)
	}
	if len(script.repairs) != 1 || script.asked != 2 {
		t.Fatalf("repairs=%d checks=%d, want 1 repair and 2 checks", len(script.repairs), script.asked)
	}
}

// A re-check can raise several findings at once. None of them has been
// repaired, so the second round repairs them together.
func TestSecondRepairRoundRepairsEveryNewFinding(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	script := &secondRoundScript{t: t, brief: secondRoundBrief, checks: [][]string{{firstCheckFinding}, {recheckFinding, thirdFinding}, nil}}
	pipe := New(Config{DB: db, RulesLLMClient: pathRule{}, LLMClient: script.client(), QualityThreshold: 3, MaxGroundingAttempts: 2, RetryBackoff: -time.Second, Logger: quietLogger()})
	item := secondRoundItem("kev:second-round-several")

	for round := 1; round <= 2; round++ {
		if err := pipe.Process(context.Background(), []scraper.RawItem{item}); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
	if reason, quarantined, err := db.PipelineQuarantineReason(item.SourceID); err != nil || quarantined {
		t.Fatalf("new findings quarantined without a repair: reason=%q err=%v", reason, err)
	}
	if len(script.repairs) != 2 {
		t.Fatalf("repairs = %d, want 2", len(script.repairs))
	}
	if second := script.repairs[1]; !strings.Contains(second, recheckFinding) || !strings.Contains(second, thirdFinding) || strings.Contains(second, firstCheckFinding) {
		t.Fatalf("second repair was not asked to fix exactly the re-check's findings:\n%s", second)
	}
	if drafts := pipe.Decisions(time.Hour).Drafts; drafts != 1 {
		t.Fatalf("drafts = %d, want 1", drafts)
	}
}

// Every round spends one attempt of the budget, however many new findings the
// re-checks keep raising.
func TestEveryRepairRoundSpendsOneAttempt(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	script := &secondRoundScript{t: t, brief: secondRoundBrief, checks: [][]string{{firstCheckFinding}, {recheckFinding}, {thirdFinding}, {fourthFinding}}}
	pipe := New(Config{DB: db, LLMClient: script.client(), QualityThreshold: 3, MaxGroundingAttempts: 3, RetryBackoff: -time.Second, Logger: quietLogger()})
	item := secondRoundItem("kev:second-round-three-attempts")

	for round := 1; round <= 4; round++ {
		if err := pipe.Process(context.Background(), []scraper.RawItem{item}); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
	if len(script.repairs) != 3 || script.asked != 4 {
		t.Fatalf("repairs=%d checks=%d, want 3 repairs and 4 checks under a budget of 3", len(script.repairs), script.asked)
	}
	reason, quarantined, err := db.PipelineQuarantineReason(item.SourceID)
	if err != nil || !quarantined || !strings.Contains(reason, fourthFinding) {
		t.Fatalf("exhausted candidate not quarantined with its last finding: quarantined=%v reason=%q err=%v", quarantined, reason, err)
	}
}

// A provider outage during the second repair leaves the finding unrepaired.
// The next run repairs it; it must not count as a finding that survived.
func TestOutageDuringSecondRepairKeepsTheFindingRepairable(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	script := &secondRoundScript{t: t, brief: secondRoundBrief, repairOutage: 2, checks: [][]string{{firstCheckFinding}, {recheckFinding}, nil}}
	pipe := New(Config{DB: db, RulesLLMClient: pathRule{}, LLMClient: script.client(), QualityThreshold: 3, MaxGroundingAttempts: 3, RetryBackoff: -time.Second, Logger: quietLogger()})
	item := secondRoundItem("kev:second-round-outage")

	if err := pipe.Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	_ = pipe.Process(context.Background(), []scraper.RawItem{item}) // the repair call fails
	if script.repairOutage != 0 || len(script.repairs) != 1 {
		t.Fatalf("fixture: the second repair call did not fail: outage=%d repairs=%d", script.repairOutage, len(script.repairs))
	}
	if err := pipe.Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	if reason, quarantined, err := db.PipelineQuarantineReason(item.SourceID); err != nil || quarantined {
		t.Fatalf("unrepaired finding quarantined after an outage: reason=%q err=%v", reason, err)
	}
	if len(script.repairs) != 2 || !strings.Contains(script.repairs[1], recheckFinding) {
		t.Fatalf("the finding was not repaired after the outage: %d repairs", len(script.repairs))
	}
	if drafts := pipe.Decisions(time.Hour).Drafts; drafts != 1 {
		t.Fatalf("drafts = %d, want 1", drafts)
	}
}
