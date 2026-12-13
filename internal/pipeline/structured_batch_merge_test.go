package pipeline

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"gopkg.in/yaml.v3"
)

func TestPendingMergeGroundingKeepsItsReservedAssessmentAcrossRestart(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := seedMergeReview(t, db)
	before, err := db.GetDraft("draft-existing")
	if err != nil {
		t.Fatal(err)
	}
	checks, extractions := 0, 0
	for visit := 0; visit < 4; visit++ {
		p := mergeReviewPipeline(t, db, &checks, &extractions, &llm.PendingBatchError{Keys: []string{"reserved-merge"}})
		ctx, _ := llm.WithStructuredBatch(context.Background())
		_ = p.processItem(ctx, item) // Routing may return a wrapped pending error or retain it.
		cp, err := db.GetProcessingCheckpoint(item.SourceID)
		if err != nil || cp == nil {
			t.Fatalf("pending merge lost checkpoint: %v", err)
		}
		var saved processingCandidate
		if err := yaml.Unmarshal([]byte(cp.Payload), &saved); err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := yaml.Unmarshal([]byte(cp.Payload), &fields); err != nil {
			t.Fatal(err)
		}
		if saved.MergeAttempts != 1 || saved.ReviewHold || !cp.RetryAt.IsZero() || fields["mergebatchpending"] != true {
			t.Fatalf("pending assessment consumed retry budget or became held: visit=%d attempts=%d hold=%v retry=%s pending=%v", visit, saved.MergeAttempts, saved.ReviewHold, cp.RetryAt, fields["mergebatchpending"])
		}
		if p.Decisions(time.Hour).Failed != 0 {
			t.Fatal("queued merge counted as processing failure")
		}
	}
	if checks != 4 || extractions != 1 {
		t.Fatalf("pending checkpoint did not resume exact check: checks=%d extractions=%d", checks, extractions)
	}
	assertDeferredSourceState(t, db, item, before)
}

func TestPendingMergeCompletedFailureKeepsOriginalRetryLimit(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := seedMergeReview(t, db)
	checks, extractions := 0, 0
	p := mergeReviewPipeline(t, db, &checks, &extractions, &llm.PendingBatchError{Keys: []string{"reserved-merge"}})
	ctx, _ := llm.WithStructuredBatch(context.Background())
	_ = p.processItem(ctx, item)
	for attempt := 1; attempt <= 2; attempt++ {
		p = mergeReviewPipeline(t, db, &checks, &extractions, errors.New("completed checker unavailable"))
		_ = p.processItem(ctx, item)
		cp, err := db.GetProcessingCheckpoint(item.SourceID)
		if err != nil || cp == nil {
			t.Fatal(err)
		}
		var saved processingCandidate
		if err := yaml.Unmarshal([]byte(cp.Payload), &saved); err != nil {
			t.Fatal(err)
		}
		if saved.MergeAttempts != attempt || saved.MergeBatchPending || saved.ReviewHold != (attempt == 2) {
			t.Fatalf("completed failure weakened retry limit: attempt=%d saved=%+v", attempt, saved)
		}
		cp.RetryAt = time.Now().Add(-time.Second)
		if err := db.PutProcessingCheckpoint(*cp); err != nil {
			t.Fatal(err)
		}
	}
}
