package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
)

func TestHuntLeadCallsAreAttributedWithoutLosingSource(t *testing.T) {
	db := mustOpenTestDB(t)
	t.Cleanup(func() { db.Close() })
	var got []llm.CallMetadata
	client := shutdownStageLLM{
		generate: func(context.Context, string, string) (string, error) { return "", errors.New("unexpected generate") },
		generateJSON: func(ctx context.Context, _, system string, out any) error {
			got = append(got, llm.CallMetadataFromContext(ctx))
			switch system {
			case huntLeadRepairSystem:
				out.(*huntLeadRepairResult).HuntLeads = []huntLeadSuggestion{{Lead: "Scheduled tasks named Updater", TechniqueID: "T1053", DataNeeded: []string{"Task creation events"}, Evidence: "The loader creates a scheduled task named Updater."}}
			case groundingClaimsSystem:
				out.(*GroundingResult).Grounded = true
			default:
				return fmt.Errorf("unexpected system")
			}
			return nil
		},
	}
	p := New(Config{DB: db, LLMClient: client, QualityThreshold: 3, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{SourceID: "test-source", AttemptID: "test-attempt"})
	item := scraper.RawItem{Title: "Loader", Content: "The loader creates a scheduled task named Updater."}
	if _, ok := p.repairMissingHuntLeadGrounded(ctx, item, ttpsOnlyBriefYAML); !ok {
		t.Fatal("fixture did not repair")
	}
	want := []llm.CallMetadata{{SourceID: "test-source", AttemptID: "test-attempt", Stage: "hunt_lead_repair"}, {SourceID: "test-source", AttemptID: "test-attempt", Stage: "hunt_lead_grounding"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got attribution %#v; want %#v", got, want)
	}
}
