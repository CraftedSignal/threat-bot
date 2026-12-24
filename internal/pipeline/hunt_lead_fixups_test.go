package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/scraper"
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
	if ok || calls != 1 || got != ttpsOnlyBriefYAML {
		t.Fatalf("ungrounded repair: ok=%v calls=%d changed=%v; the brief must stay as it was and held", ok, calls, got != ttpsOnlyBriefYAML)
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
// the brief's title and each lead's technique, which the repair does not
// write. A title that names a product from the CVE record ("Movable Type and
// PowerCMS") was then judged against the item's text alone, which names one
// product, and the lead was thrown away for it; a technique mapping that the
// whole-brief check had accepted was disputed a second time. Of 73 rejected
// leads on record, 43 were rejected for those two parts only, and each left a
// brief held for review with no lead.
//
// What can go wrong, and is tested here:
//
//   - the title is judged again, against less evidence than it was grounded on;
//   - the technique of a lead is judged again: it is one of the brief's own
//     techniques, and that mapping has its owner in the whole-brief check;
//   - text the repair wrote is left out of the check, so it would clear the
//     hold unchecked: the lead, its evidence, the data it needs, and its labels.
func TestHuntLeadCheckJudgesOnlyWhatTheRepairWrote(t *testing.T) {
	item := scraper.RawItem{Title: "Example Store advisory", URL: "https://example.com/a", Content: "The loader creates a scheduled task named Updater."}
	brief := strings.Replace(ttpsOnlyBriefYAML, "title: Loader abuses scheduled tasks", "title: Example Store and Example Engine loader", 1)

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
	if !ok || !strings.Contains(got, "technique_id: T1053") {
		t.Fatalf("ok=%v; the repaired brief keeps the lead with its technique:\n%s", ok, got)
	}
	if strings.Contains(view, "Example Engine") {
		t.Error("the brief's title is judged again by the check of the lead")
	}
	if strings.Contains(view, "T1053") {
		t.Error("the technique of the lead is judged again by the check of the lead")
	}
	for _, written := range []string{"Scheduled tasks named Updater", "The loader creates a scheduled task named Updater.", "Task creation events", "medium", "low", "hunt_now"} {
		if !strings.Contains(view, written) {
			t.Errorf("%q is written by the repair and is not checked", written)
		}
	}
}
