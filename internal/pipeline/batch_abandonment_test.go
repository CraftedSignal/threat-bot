package pipeline

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
)

const abandonedBatchReference = "abandoned:review:terminal_output_unavailable:projects/p/locations/eu/batchPredictionJobs/1"

func batchReviewPipeline(t *testing.T, review error, logs *bytes.Buffer) (*Pipeline, func() int, func()) {
	t.Helper()
	db := mustOpenTestDB(t)
	extractions := 0
	client := shutdownStageLLM{generate: func(context.Context, string, string) (string, error) {
		return validWindowsPathBriefYAML, nil
	}, generateJSON: func(_ context.Context, _, system string, out any) error {
		if system == extractionSystemPrompt {
			extractions++
			return fmt.Errorf("batch recovery: %w", review)
		}
		if q, ok := out.(*QualityScore); ok {
			*q = QualityScore{Credibility: 5, Actionability: 5, Novelty: 5}
		}
		return nil
	}}
	p := New(Config{DB: db, LLMClient: client, QualityThreshold: 1, Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	return p, func() int { return extractions }, func() { db.Close() }
}

// Abandoning paid batch work is the operator's decision to give the item up:
// the tombstone stays, so its request can never be answered. The item was
// still revisited every few minutes and deferred each time, with no end.
func TestItemWhoseBatchWorkWasAbandonedIsDroppedOnce(t *testing.T) {
	var logs bytes.Buffer
	review := &llm.BatchReviewError{Reference: abandonedBatchReference, Reason: "abandoned", Pending: &llm.PendingBatchError{Keys: []string{"paid"}}}
	p, extractions, closeDB := batchReviewPipeline(t, review, &logs)
	defer closeDB()
	item := scraper.RawItem{SourceID: "batch:abandoned", Source: "cisa", Title: "Vendor notice", Content: strings.Repeat("Concrete process telemetry evidence. ", 20), Enriched: true}
	for range 2 {
		if err := p.Process(context.Background(), []scraper.RawItem{item}); err != nil {
			t.Fatal(err)
		}
	}
	if seen, _ := p.db.HasSeen(item.SourceID); !seen {
		t.Fatal("item with abandoned batch work stays queued for another visit")
	}
	if reason, held, err := p.db.PipelineQuarantineReason(item.SourceID); err != nil || !held || !strings.Contains(reason, "abandoned") {
		t.Fatalf("dropped item has no record: held=%v reason=%q err=%v", held, reason, err)
	}
	if extractions() != 1 {
		t.Fatalf("item was visited %d times, want once", extractions())
	}
	if strings.Contains(logs.String(), `"msg":"pipeline error"`) || strings.Contains(logs.String(), `"level":"ERROR"`) || p.Decisions(time.Hour).Failed != 0 {
		t.Fatalf("operator decision reported as a failure: %s", logs.String())
	}
	if n := strings.Count(logs.String(), `"error_class":"batch_abandoned"`); n != 1 {
		t.Fatalf("drop logged %d times, want once: %s", n, logs.String())
	}
}

// Work that still waits for the operator's review is deferred, not dropped.
func TestItemHeldForBatchReviewStaysDeferred(t *testing.T) {
	var logs bytes.Buffer
	review := &llm.BatchReviewError{Reference: strings.TrimPrefix(abandonedBatchReference, "abandoned:"), Reason: "terminal_output_unavailable", Pending: &llm.PendingBatchError{Keys: []string{"paid"}}}
	p, _, closeDB := batchReviewPipeline(t, review, &logs)
	defer closeDB()
	item := scraper.RawItem{SourceID: "batch:review", Source: "cisa", Title: "Vendor notice", Content: strings.Repeat("Concrete process telemetry evidence. ", 20), Enriched: true}
	if err := p.Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	if seen, _ := p.db.HasSeen(item.SourceID); seen {
		t.Fatal("item awaiting review was consumed")
	}
	if _, held, _ := p.db.PipelineQuarantineReason(item.SourceID); held {
		t.Fatal("item awaiting review was quarantined")
	}
	if !strings.Contains(logs.String(), `"error_class":"batch_pending"`) {
		t.Fatalf("missing deferral diagnostic: %s", logs.String())
	}
}

// A prefetch round keeps one pending error for all of its requests, and its
// cause carries every hold of the round. An item that only waits for a running
// job returns that shared error: the abandonment inside it belongs to another
// item, so this one stays deferred.
func TestItemSharingARoundWithAbandonedWorkStaysDeferred(t *testing.T) {
	var logs bytes.Buffer
	abandoned := &llm.BatchReviewError{Reference: abandonedBatchReference, Reason: "abandoned", Pending: &llm.PendingBatchError{Keys: []string{"abandoned"}}}
	round := &llm.PendingBatchError{Keys: []string{"abandoned", "running"}, Cause: errors.Join(abandoned, &llm.PendingBatchError{Keys: []string{"running"}})}
	p, _, closeDB := batchReviewPipeline(t, round, &logs)
	defer closeDB()
	item := scraper.RawItem{SourceID: "batch:running", Source: "cisa", Title: "Vendor notice", Content: strings.Repeat("Concrete process telemetry evidence. ", 20), Enriched: true}
	if err := p.Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	if seen, _ := p.db.HasSeen(item.SourceID); seen {
		t.Fatal("item waiting for a running job was consumed because another item's work was abandoned")
	}
	if _, held, _ := p.db.PipelineQuarantineReason(item.SourceID); held {
		t.Fatal("item waiting for a running job was quarantined as abandoned")
	}
	if strings.Contains(logs.String(), `"error_class":"batch_abandoned"`) || !strings.Contains(logs.String(), `"error_class":"batch_pending"`) {
		t.Fatalf("item waiting for a running job was not deferred: %s", logs.String())
	}
}
