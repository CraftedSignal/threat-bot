package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"gopkg.in/yaml.v3"
)

func groundedHuntLeadPipeline(t *testing.T, grounded bool, groundingErr error, groundingCalls *int) *Pipeline {
	t.Helper()
	db := mustOpenTestDB(t)
	t.Cleanup(func() { db.Close() })
	client := shutdownStageLLM{
		generate: func(context.Context, string, string) (string, error) { return "", errors.New("unexpected Generate") },
		generateJSON: func(_ context.Context, prompt, system string, out any) error {
			switch system {
			case huntLeadRepairSystem:
				out.(*huntLeadRepairResult).HuntLeads = []huntLeadSuggestion{{
					Lead: "Scheduled tasks named Updater", TechniqueID: "T1053",
					DataNeeded: []string{"Task creation events"}, Evidence: "The loader creates a scheduled task named Updater.",
				}}
				return nil
			case groundingClaimsSystem:
				*groundingCalls++
				if !strings.Contains(prompt, "Scheduled tasks named Updater") {
					return fmt.Errorf("grounding was not run on the repaired brief")
				}
				if groundingErr != nil {
					return groundingErr
				}
				res := out.(*GroundingResult)
				res.Grounded = grounded
				if !grounded {
					res.Issues = []string{"hunt lead invents telemetry"}
				}
				return nil
			}
			return fmt.Errorf("unexpected JSON system: %s", system)
		},
	}
	return New(Config{DB: db, LLMClient: client, QualityThreshold: 3, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
}

func TestHuntLeadRepairIsGroundedBeforeItClearsReview(t *testing.T) {
	item := scraper.RawItem{Title: "Loader", URL: "https://example.com/a", Content: "The loader creates a scheduled task named Updater."}

	calls := 0
	p := groundedHuntLeadPipeline(t, true, nil, &calls)
	got, ok := p.repairMissingHuntLeadGrounded(context.Background(), item, ttpsOnlyBriefYAML)
	if !ok || calls != 1 || len(ValidatePublicationConsistency(got)) != 0 {
		t.Fatalf("grounded repair: ok=%v calls=%d issues=%v", ok, calls, ValidatePublicationConsistency(got))
	}

	calls = 0
	p = groundedHuntLeadPipeline(t, false, nil, &calls)
	got, ok = p.repairMissingHuntLeadGrounded(context.Background(), item, ttpsOnlyBriefYAML)
	// A refused lead is written once more, and that lead is checked too.
	if ok || calls != 2 || got != ttpsOnlyBriefYAML {
		t.Fatalf("ungrounded repair: ok=%v calls=%d changed=%v; the brief must stay as it was and held after two checked leads", ok, calls, got != ttpsOnlyBriefYAML)
	}
	if len(ValidatePublicationConsistency(got)) == 0 {
		t.Fatal("an ungrounded repair cleared the review issue")
	}

	calls = 0
	p = groundedHuntLeadPipeline(t, true, errors.New("model down"), &calls)
	if got, ok = p.repairMissingHuntLeadGrounded(context.Background(), item, ttpsOnlyBriefYAML); ok || got != ttpsOnlyBriefYAML {
		t.Fatal("a failed grounding check must leave the brief held")
	}
}

func TestHuntLeadRepairGroundsOnlyTheAddedLeads(t *testing.T) {
	item := scraper.RawItem{Title: "Loader", URL: "https://example.com/a", Content: "The loader creates a scheduled task named Updater."}
	brief := ttpsOnlyBriefYAML + "pipeline_added_field: Deterministic enrichment text absent from the source.\n"

	db := mustOpenTestDB(t)
	t.Cleanup(func() { db.Close() })
	client := shutdownStageLLM{
		generate: func(context.Context, string, string) (string, error) { return "", errors.New("unexpected Generate") },
		generateJSON: func(_ context.Context, prompt, system string, out any) error {
			switch system {
			case huntLeadRepairSystem:
				out.(*huntLeadRepairResult).HuntLeads = []huntLeadSuggestion{{
					Lead: "Scheduled tasks named Updater", TechniqueID: "T1053",
					DataNeeded: []string{"Task creation events"}, Evidence: "The loader creates a scheduled task named Updater.",
				}}
				return nil
			case groundingClaimsSystem:
				// A whole-brief check would see the pipeline-added field and fail.
				out.(*GroundingResult).Grounded = !strings.Contains(prompt, "Deterministic enrichment text")
				return nil
			}
			return fmt.Errorf("unexpected JSON system: %s", system)
		},
	}
	p := New(Config{DB: db, LLMClient: client, QualityThreshold: 3, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	got, ok := p.repairMissingHuntLeadGrounded(context.Background(), item, brief)
	if !ok || !strings.Contains(got, "Scheduled tasks named Updater") {
		t.Fatalf("ok=%v; grounding must only cover the added hunt leads", ok)
	}
}

// The check of a generated hunt lead exists because the lead's text is
// model-written and may not clear a review hold unchecked. It was also shown
// the brief's title and each lead's technique, and it is given the item's text
// alone, not the CVE record the brief was checked against. A title that names
// a vendor from the record ("Example Corp Example Engine", where the item
// names Example Engine) was reported as unsupported and the lead was thrown
// away for it; a technique mapping that the whole-brief check had accepted was
// disputed a second time. Of 37 rejections on record, 13 named only the title,
// 8 only the technique and 1 a field that is not in the view; each left a
// brief held for review with no lead.
//
// What can go wrong, and is tested here:
//
//   - the title is judged again by this check;
//   - the technique of a lead is judged again. The repair picks it from the
//     brief's own techniques, whose mapping was judged with the brief. Which
//     of them a lead is filed under is judged nowhere, before or after;
//   - anything else of the brief reaches the view (the summary, the rest of
//     the action plan): text the repair did not write sinks the lead again;
//   - text the repair wrote is left out of the check and would clear the hold
//     unchecked: a second lead, or a lead's text, evidence, data or labels.
func TestHuntLeadCheckJudgesOnlyWhatTheRepairWrote(t *testing.T) {
	item := scraper.RawItem{Title: "Example Engine loader", URL: "https://example.com/a", Content: "The loader creates a scheduled task named Updater."}
	// A complete technique entry survives validation, so the brief keeps it.
	brief := strings.NewReplacer("title: Loader abuses scheduled tasks", "title: Example Corp Example Engine loader",
		"  - technique_id: T1053", "  - tactic_id: TA0003\n    tactic_name: Persistence\n    technique_id: T1053").Replace(ttpsOnlyBriefYAML) +
		"action_plan:\n  gaps:\n    - Patch availability unknown.\n"

	db := mustOpenTestDB(t)
	t.Cleanup(func() { db.Close() })
	var view string
	client := shutdownStageLLM{
		generate: func(context.Context, string, string) (string, error) { return "", errors.New("unexpected Generate") },
		generateJSON: func(_ context.Context, prompt, system string, out any) error {
			switch system {
			case huntLeadRepairSystem:
				out.(*huntLeadRepairResult).HuntLeads = []huntLeadSuggestion{{
					Lead: "Scheduled tasks named Updater", TechniqueID: "T1053", Priority: "medium", Confidence: "low", Disposition: "hunt_now",
					DataNeeded: []string{"Task creation events"}, Evidence: "The loader creates a scheduled task named Updater.",
				}, {
					Lead: "Tasks created outside change windows", TechniqueID: "T1053",
					DataNeeded: []string{"Scheduler operational log"}, Evidence: "A scheduled task gives the loader persistence.",
				}}
				return nil
			case groundingClaimsSystem:
				_, view, _ = strings.Cut(prompt, "## Generated Brief (YAML)")
				out.(*GroundingResult).Grounded = true
				return nil
			}
			return fmt.Errorf("unexpected JSON system: %s", system)
		},
	}
	p := New(Config{DB: db, LLMClient: client, QualityThreshold: 3, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})

	got, ok := p.repairMissingHuntLeadGrounded(context.Background(), item, brief)
	if !ok || strings.Count(got, "technique_id: T1053") != 3 {
		t.Fatalf("ok=%v; the repaired brief keeps both leads with their technique:\n%s", ok, got)
	}
	var doc map[string]map[string][]map[string]any
	if err := yaml.Unmarshal([]byte(view[:strings.Index(view, "\n\nAssess the supplied YAML")]), &doc); err != nil {
		t.Fatalf("the view is not the hunt leads and nothing else: %v\n%s", err, view)
	}
	if len(doc) != 1 || len(doc["action_plan"]) != 1 || len(doc["action_plan"]["hunt_leads"]) != 2 {
		t.Errorf("the view holds more or less than the two leads the repair wrote:\n%s", view)
	}
	for _, lead := range doc["action_plan"]["hunt_leads"] {
		for key := range lead {
			if !slices.Contains([]string{"lead", "evidence", "data_needed", "priority", "confidence", "disposition"}, key) {
				t.Errorf("a lead in the view carries %q, which the repair did not write", key)
			}
		}
	}
	if strings.Contains(view, "Example Corp") {
		t.Error("the brief's title is judged again by the check of the lead")
	}
	if strings.Contains(view, "T1053") {
		t.Error("the technique of the lead is judged again by the check of the lead")
	}
	for _, written := range []string{"Scheduled tasks named Updater", "The loader creates a scheduled task named Updater.", "Task creation events", "medium", "low", "hunt_now",
		"Tasks created outside change windows", "A scheduled task gives the loader persistence.", "Scheduler operational log"} {
		if !strings.Contains(view, written) {
			t.Errorf("%q is written by the repair and is not checked", written)
		}
	}
}
