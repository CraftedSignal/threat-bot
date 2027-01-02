package pipeline

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"gopkg.in/yaml.v3"
)

// secondRoundScript answers one candidate's grounding checks in order and
// records what each repair was asked to fix.
type secondRoundScript struct {
	t          *testing.T
	brief      string
	checks     [][]string // findings per grounding check; none means grounded
	asked      int
	assemblies int
	repairs    []string

	repaired     string   // brief a repair returns; empty returns brief
	detection    string   // answer to a Sigma rule repair
	repairOutage int      // repair call, counted from 1, that fails once
	stages       []string // stage of every model call, in order
}

func (s *secondRoundScript) client() shutdownStageLLM {
	return shutdownStageLLM{
		generate: func(ctx context.Context, prompt, system string) (string, error) {
			stage := llm.CallMetadataFromContext(ctx).Stage
			s.stages = append(s.stages, stage)
			switch {
			case stage == "rule_repair":
				return s.detection, nil
			case strings.HasPrefix(system, groundingRepairSystemPrompt):
				if s.repairOutage == len(s.repairs)+1 {
					s.repairOutage = 0
					return "", errors.New("provider unavailable")
				}
				s.repairs = append(s.repairs, prompt)
				if s.repaired != "" {
					return s.repaired, nil
				}
			default:
				s.assemblies++
			}
			return s.brief, nil
		},
		generateJSON: func(ctx context.Context, _, system string, out any) error {
			s.stages = append(s.stages, llm.CallMetadataFromContext(ctx).Stage)
			if system != groundingSystem {
				return fmt.Errorf("unexpected JSON system: %s", system)
			}
			if s.asked >= len(s.checks) {
				s.t.Errorf("grounding check %d was not expected", s.asked+1)
				return fmt.Errorf("unscripted grounding check")
			}
			result := out.(*GroundingResult)
			result.Issues = s.checks[s.asked]
			result.Grounded = len(result.Issues) == 0
			s.asked++
			return nil
		},
	}
}

const (
	firstCheckFinding = "the attack chain is not in the source"
	recheckFinding    = "the brief does not say that the hosted service is unaffected"
	thirdFinding      = "the fixed release is not in the source"
)

var secondRoundBrief = strings.Replace(validWindowsPathBriefYAML, "    detection:\n", "    logsource:\n      category: process_creation\n      product: windows\n    detection:\n", 1)

func secondRoundItem(id string) scraper.RawItem {
	return scraper.RawItem{SourceID: id, Source: "cisa-kev", URL: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", Title: "Vendor security advisory", Content: strings.Repeat("Confirmed vendor notice. ", 30), SigmaRule: &scraper.SigmaRule{Title: "Rule"}}
}

// A re-check can pass the repaired claim and raise a different finding. That
// finding has never been repaired, so the retained candidate must get one
// repair for it instead of being quarantined when its retry comes due.
func TestRetainedRecheckFindingGetsOneMoreRepairRound(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	script := &secondRoundScript{t: t, brief: secondRoundBrief, checks: [][]string{{firstCheckFinding}, {recheckFinding}, nil}}
	pipe := New(Config{DB: db, RulesLLMClient: pathRule{}, LLMClient: script.client(), QualityThreshold: 3, MaxGroundingAttempts: 2, RetryBackoff: -time.Second, Logger: quietLogger()})
	item := secondRoundItem("kev:second-round")

	if err := pipe.Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	if seen, _ := db.HasSeen(item.SourceID); seen || script.asked != 2 || len(script.repairs) != 1 {
		t.Fatalf("first round: seen=%v checks=%d repairs=%d, want a retained candidate after 2 checks and 1 repair", seen, script.asked, len(script.repairs))
	}

	if err := pipe.Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	if reason, quarantined, err := db.PipelineQuarantineReason(item.SourceID); err != nil || quarantined {
		t.Fatalf("finding first raised by the re-check was quarantined without a repair: reason=%q err=%v", reason, err)
	}
	if len(script.repairs) != 2 || script.asked != 3 || script.assemblies != 1 {
		t.Fatalf("second round: repairs=%d checks=%d assemblies=%d, want 2, 3 and 1", len(script.repairs), script.asked, script.assemblies)
	}
	if !strings.Contains(script.repairs[1], recheckFinding) || strings.Contains(script.repairs[1], firstCheckFinding) {
		t.Fatalf("second repair was not asked to fix exactly the re-check's finding:\n%s", script.repairs[1])
	}
	if drafts := pipe.Decisions(time.Hour).Drafts; drafts != 1 {
		t.Fatalf("drafts = %d, want the repaired brief saved as 1 draft", drafts)
	}
}

// The second round is the last one under the production budget of two
// attempts: a third new finding ends in quarantine, not in a third repair.
func TestSecondRepairRoundIsTheLastUnderTheAttemptBudget(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	script := &secondRoundScript{t: t, brief: secondRoundBrief, checks: [][]string{{firstCheckFinding}, {recheckFinding}, {thirdFinding}}}
	pipe := New(Config{DB: db, LLMClient: script.client(), QualityThreshold: 3, MaxGroundingAttempts: 2, RetryBackoff: -time.Second, Logger: quietLogger()})
	item := secondRoundItem("kev:second-round-budget")

	for round := 1; round <= 3; round++ {
		if err := pipe.Process(context.Background(), []scraper.RawItem{item}); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
	if len(script.repairs) != 2 || script.asked != 3 {
		t.Fatalf("repairs=%d checks=%d, want exactly 2 repairs and 3 checks", len(script.repairs), script.asked)
	}
	reason, quarantined, err := db.PipelineQuarantineReason(item.SourceID)
	if err != nil || !quarantined || !strings.Contains(reason, thirdFinding) {
		t.Fatalf("exhausted candidate not quarantined with its last finding: quarantined=%v reason=%q err=%v", quarantined, reason, err)
	}
	if drafts := pipe.Decisions(time.Hour).Drafts; drafts != 0 {
		t.Fatalf("drafts = %d, want none", drafts)
	}
}

// A finding that survives its own repair is not repaired a second time, even
// when attempts remain.
func TestFindingThatSurvivesItsRepairIsQuarantined(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	script := &secondRoundScript{t: t, brief: secondRoundBrief, checks: [][]string{{firstCheckFinding}, {recheckFinding}, {recheckFinding}}}
	pipe := New(Config{DB: db, LLMClient: script.client(), QualityThreshold: 3, MaxGroundingAttempts: 5, RetryBackoff: -time.Second, Logger: quietLogger()})
	item := secondRoundItem("kev:second-round-survivor")

	for round := 1; round <= 3; round++ {
		if err := pipe.Process(context.Background(), []scraper.RawItem{item}); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
	if len(script.repairs) != 2 || script.asked != 3 {
		t.Fatalf("repairs=%d checks=%d, want exactly 2 repairs and 3 checks", len(script.repairs), script.asked)
	}
	if _, quarantined, err := db.PipelineQuarantineReason(item.SourceID); err != nil || !quarantined {
		t.Fatalf("surviving finding not quarantined: quarantined=%v err=%v", quarantined, err)
	}
	if cp, err := db.GetProcessingCheckpoint(item.SourceID); err != nil || cp != nil {
		t.Fatalf("quarantined candidate kept a retry checkpoint: %+v %v", cp, err)
	}
}

// A checkpoint retained before repaired findings were recorded cannot show
// whether its finding is new. It keeps the earlier outcome: quarantine on
// resume, without another paid call.
func TestRetainedCheckpointWithoutRepairRecordKeepsEarlierOutcome(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	script := &secondRoundScript{t: t, brief: secondRoundBrief}
	pipe := New(Config{DB: db, LLMClient: script.client(), MaxGroundingAttempts: 2, RetryBackoff: -time.Second, Logger: quietLogger()})
	item := secondRoundItem("kev:second-round-legacy")
	issue := "brief: " + recheckFinding
	history, _ := trackGroundingIssueCycle(nil, []string{issue})
	state := processingCandidate{Item: item, BriefYAML: secondRoundBrief, Score: 5, Confidence: 1, Issues: []string{issue}, GroundingFindingPolicy: groundingFindingPolicyVersion, GroundingIssueHistory: history, GroundingAttemptCount: 1, GroundingRecheckFailed: true}

	if err := pipe.processCandidate(context.Background(), pipe.processingInputKey(item), state); err != nil {
		t.Fatal(err)
	}
	if _, quarantined, err := db.PipelineQuarantineReason(item.SourceID); err != nil || !quarantined {
		t.Fatalf("earlier checkpoint not quarantined: quarantined=%v err=%v", quarantined, err)
	}
	if script.asked != 0 || len(script.repairs) != 0 || script.assemblies != 0 {
		t.Fatalf("earlier checkpoint bought paid work: checks=%d repairs=%d assemblies=%d", script.asked, len(script.repairs), script.assemblies)
	}
}

// The findings a repair was asked to fix must survive a restart, or a resumed
// candidate would repair the same finding again.
func TestRepairedFindingsPersistInCandidateCheckpoint(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	script := &secondRoundScript{t: t, brief: secondRoundBrief, checks: [][]string{{firstCheckFinding}, {recheckFinding}}}
	pipe := New(Config{DB: db, LLMClient: script.client(), QualityThreshold: 3, MaxGroundingAttempts: 2, RetryBackoff: -time.Second, Logger: quietLogger()})
	item := secondRoundItem("kev:second-round-checkpoint")
	if err := pipe.Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("retained candidate has no checkpoint: %+v %v", cp, err)
	}
	var saved processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.GroundingRepairedIssues) != 1 || !strings.Contains(saved.GroundingRepairedIssues[0], firstCheckFinding) {
		t.Fatalf("repaired findings = %v, want the first check's finding", saved.GroundingRepairedIssues)
	}
	if !saved.GroundingRecheckFailed || len(saved.Issues) != 1 || !strings.Contains(saved.Issues[0], recheckFinding) {
		t.Fatalf("retained finding = %v (recheck failed %v), want the re-check's finding", saved.Issues, saved.GroundingRecheckFailed)
	}
}

// A brief that passed its check carries no round records into a later check.
func TestPassedGroundingClearsRoundRecords(t *testing.T) {
	state := processingCandidate{BriefYAML: "before", Issues: []string{"finding"}, GroundingIssueHistory: []string{"seen"}, GroundingRepairedIssues: []string{"repaired"}, GroundingAttemptCount: 2, GroundingRecheckFailed: true, SploitusPoCRecheckPending: true, CNAEndpointRecheckPending: true}
	state.groundingPassed("after")
	if state.BriefYAML != "after" || state.Issues != nil || state.GroundingIssueHistory != nil || state.GroundingAttemptCount != 0 || state.GroundingRecheckFailed || state.SploitusPoCRecheckPending || state.CNAEndpointRecheckPending {
		t.Fatalf("passed candidate kept round state: %+v", state)
	}
	if state.GroundingRepairedIssues != nil {
		t.Fatalf("passed candidate kept its repaired findings: %v", state.GroundingRepairedIssues)
	}
}
