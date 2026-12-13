package pipeline

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
)

type failedHeldCacheStore struct{ err error }

func (s failedHeldCacheStore) GetLLMCache(string) (string, bool, error) {
	return "", false, s.err
}
func (s failedHeldCacheStore) PutLLMCache(string, string) error { return nil }

func TestHeldMergeCacheReadFailureDoesNotBuyWork(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := seedMergeReview(t, db)
	checks, extractions := 0, 0
	p := mergeReviewPipeline(t, db, &checks, &extractions, nil)
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateDraftYAML("draft-existing", strings.Replace(mergeReviewYAML, "A WidgetServer vulnerability was disclosed.", "A corrected WidgetServer vulnerability scope was disclosed.", 1)); err != nil {
		t.Fatal(err)
	}
	before, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || before == nil {
		t.Fatalf("held checkpoint: %v", err)
	}
	cacheFailure := errors.New("cache storage unavailable")
	inner := &cacheOnlyReviewClient{shutdownStageLLM: p.llmClient.(shutdownStageLLM)}
	p.llmClient = llm.NewCachedClient(inner, "test-model", failedHeldCacheStore{cacheFailure}, quietLogger())
	err = p.processItem(context.Background(), item)
	if inner.providerCalls != 0 || checks != 1 {
		t.Fatalf("cache read failure bought provider work: calls=%d checks=%d", inner.providerCalls, checks)
	}
	if !errors.Is(err, cacheFailure) {
		t.Fatalf("cache failure hidden: %v", err)
	}
	after, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || after == nil || *after != *before {
		t.Fatalf("cache failure replaced held paid work: %+v %v", after, err)
	}
}
