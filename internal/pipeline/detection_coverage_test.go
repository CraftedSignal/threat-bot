package pipeline

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// A brief that names TTPs is asked for a way to look for them: a rule, or a
// hunt lead that the pipeline has a model write and fact-check, in one
// attempt. Having neither was a publication requirement. A brief whose lead
// failed its check therefore became a held draft that nothing could publish:
// the release of cleared holds read the same finding every cycle, and the
// publisher refused an operator's approval for the same rule. In seven days
// this held 108 fact-checked drafts, 96 of them for nothing else, one of them
// about a vulnerability in the CISA KEV catalog.
//
// What can go wrong, and is tested here:
//
//   - a fact-checked brief is held at assembly because its lead failed the
//     check or could not be written (the defect);
//   - the missing coverage leaves no trace: no note on the draft tells the
//     operator, and a brief that has coverage carries the note;
//   - the note is read as a hold;
//   - the lead is no longer asked for, or a grounded lead is lost;
//   - a draft that is already held for this alone stays held;
//   - a draft that is held for this and for a finding that still stands is
//     published;
//   - the finding that held a released draft disappears from its notes.
func TestBriefWithoutDetectionCoverageIsPublished(t *testing.T) {
	item := scraper.RawItem{
		SourceID: "unit42:loader", Source: "unit42", URL: "https://unit42.example/loader", Title: "Loader abuses scheduled tasks",
		Content: strings.Repeat("The loader creates a scheduled task named Updater for persistence. ", 30),
	}
	// The validator drops a technique that names no tactic.
	brief := strings.Replace(ttpsOnlyBriefYAML, "  - technique_id: T1053", "  - tactic_id: TA0003\n    tactic_name: Persistence\n    technique_id: T1053", 1)
	const generated = "Scheduled tasks named Updater"
	const assembled = "Task creation by the loader process"
	for name, tc := range map[string]struct {
		brief        string
		leadGrounded bool
		leadErr      error
		wantAttempts int
		wantLead     string // the hunt lead the published brief carries, if any
	}{
		"the lead fails its check":   {brief: brief, wantAttempts: 1},
		"the lead cannot be written": {brief: brief, leadErr: fmt.Errorf("model down"), wantAttempts: 1},
		"the lead is grounded":       {brief: brief, leadGrounded: true, wantAttempts: 1, wantLead: generated},
		"the brief came with a lead": {brief: brief + "action_plan:\n  hunt_leads:\n    - lead: " + assembled + "\n      evidence: The loader creates a scheduled task named Updater.\n      data_needed: [Task creation events]\n", wantLead: assembled},
	} {
		t.Run(name, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			leadCalls := 0
			client := shutdownStageLLM{
				generate: func(context.Context, string, string) (string, error) { return tc.brief, nil },
				generateJSON: func(_ context.Context, _, system string, out any) error {
					if score, ok := out.(*QualityScore); ok {
						*score = QualityScore{Credibility: 5, Actionability: 5, Novelty: 5, Summary: "A loader persists through scheduled tasks."}
						return nil
					}
					switch system {
					case groundingSystem:
						out.(*GroundingResult).Grounded = true
						return nil
					case huntLeadRepairSystem:
						leadCalls++
						if tc.leadErr != nil {
							return tc.leadErr
						}
						out.(*huntLeadRepairResult).HuntLeads = []huntLeadSuggestion{{
							Lead: generated, TechniqueID: "T1053",
							DataNeeded: []string{"Task creation events"}, Evidence: "The loader creates a scheduled task named Updater.",
						}}
						return nil
					case groundingClaimsSystem:
						res := out.(*GroundingResult)
						if res.Grounded = tc.leadGrounded; !res.Grounded {
							res.Issues = []string{"hunt lead invents telemetry"}
						}
						return nil
					}
					return fmt.Errorf("unexpected JSON system: %s", system)
				},
			}
			pub := &gatedPublisher{}
			var logs bytes.Buffer
			p := New(Config{DB: db, LLMClient: client, Publisher: pub, AutoPublish: true, QualityThreshold: 3, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
			if err := p.Process(context.Background(), []scraper.RawItem{item}); err != nil {
				t.Fatal(err)
			}
			var drafts []*storage.Draft
			for draft, err := range db.DraftsWithStatus(storage.StatusPending) {
				if err != nil {
					t.Fatal(err)
				}
				drafts = append(drafts, draft)
			}
			if len(drafts) != 1 || leadCalls != tc.wantAttempts {
				t.Fatalf("drafts=%d lead attempts=%d, want one draft and %d\n%s", len(drafts), leadCalls, tc.wantAttempts, logs.String())
			}
			draft := drafts[0]
			if hasEditorialHold(draft.ValidationNotes) || len(pub.queued) != 1 || pub.queued[0] != draft.ID {
				t.Fatalf("a fact-checked brief was not published: notes=%s queued=%v", draft.ValidationNotes, pub.queued)
			}
			for _, lead := range []string{generated, assembled} {
				if got := strings.Contains(draft.BriefYAML, lead); got != (lead == tc.wantLead) {
					t.Fatalf("hunt lead %q in the brief=%v, want the lead %q", lead, got, tc.wantLead)
				}
			}
			if got := strings.Contains(draft.ValidationNotes, noDetectionCoverageNote); got != (tc.wantLead == "") {
				t.Fatalf("note about missing coverage=%v on a brief with the lead %q: %s", got, tc.wantLead, draft.ValidationNotes)
			}
		})
	}
}

func TestDraftHeldForMissingDetectionCoverageIsReleased(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	pub := &gatedPublisher{}
	p := New(Config{DB: db, Publisher: pub, AutoPublish: true, Logger: quietLogger()})
	now := time.Now().UTC()
	// The finding as the releases before this one stored it on a held draft.
	const coverage = "source-supported TTPs require at least one grounded detection rule or hunt lead"
	const standing = "CVE brief requires a substantive recommendation"
	held := func(findings ...string) string {
		quoted := make([]string, len(findings))
		for i, finding := range findings {
			quoted[i] = fmt.Sprintf("%q", storage.EditorialHoldNotePrefix+finding)
		}
		return "[" + strings.Join(quoted, ",") + "]"
	}
	// A CVE brief with TTPs, no rule, no lead and no recommendation.
	unrecommended := strings.Replace(ttpsOnlyBriefYAML, "severity: medium\n", "severity: medium\ncves:\n  - id: CVE-2026-0001\n", 1)
	if issues := ValidatePublicationConsistency(ttpsOnlyBriefYAML); len(issues) != 0 {
		t.Fatalf("a brief that only lacks detection coverage has findings: %v", issues)
	}
	if issues := ValidatePublicationConsistency(unrecommended); len(issues) != 1 {
		t.Fatalf("fixture meant to keep one finding has: %v", issues)
	}
	for id, draft := range map[string]storage.Draft{
		"coverage-only":      {BriefYAML: ttpsOnlyBriefYAML, ValidationNotes: held(coverage)},
		"coverage-and-other": {BriefYAML: unrecommended, ValidationNotes: held(standing, coverage)},
	} {
		draft.ID, draft.Status, draft.Source, draft.SourceIDs, draft.CreatedAt = id, storage.StatusPending, "fixture", `["fixture:`+id+`"]`, now.Add(-time.Hour)
		if err := db.CreateDraft(&draft); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.releaseClearedEditorialHolds(now); err != nil {
		t.Fatal(err)
	}
	intents, err := db.ListPublicationIntents()
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 1 || intents[0].DraftID != "coverage-only" {
		t.Fatalf("queued for publication: %+v, want the draft that only lacked coverage", intents)
	}
	released, err := db.GetDraft("coverage-only")
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("[%q]", storage.EditorialHoldClearedPrefix+coverage); released.ValidationNotes != want {
		t.Fatalf("notes of the released draft: %s, want %s", released.ValidationNotes, want)
	}
	if kept, err := db.GetDraft("coverage-and-other"); err != nil || kept.ValidationNotes != held(standing, coverage) {
		t.Fatalf("a draft with a standing finding changed: %+v %v", kept, err)
	}
}
