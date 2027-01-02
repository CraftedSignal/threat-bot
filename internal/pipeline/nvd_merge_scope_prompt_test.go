package pipeline

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

func TestNVDMergeUsesNarrowPromptButKeepsUnsupportedFinding(t *testing.T) {
	calls := 0
	client := referenceTestLLM{respond: func(ctx context.Context, prompt, system string, _ *llm.Schema, out any) error {
		calls++
		if system != nvdMergeGroundingClaimsSystem || !strings.Contains(system, "only fields present") {
			t.Fatalf("NVD merge used wrong policy")
		}
		fields := checkedDeltaFields(t, prompt)
		if _, ok := fields["summary"]; ok {
			t.Fatal("discarded summary entered delta")
		}
		return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"summary","brief_quote":"","reason":"source does not support claimed exploit"}]}`, out)
	}}
	checker := NewGroundingChecker(client).WithLogger(quietLogger())
	item := scraper.RawItem{SourceID: "nvd:CVE-2026-1234", Source: "nvd", Title: "CVE-2026-1234", Content: "Example affected product"}
	delta := mergeAppliedDelta(item, &ExtractionResult{AffectedProducts: []string{"Example"}, Summary: "not applied"}, map[string]any{}, nil)
	ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{Stage: "merge_delta_grounding"})
	result, err := checker.CheckMergeDelta(ctx, item, delta)
	if err != nil || result == nil || result.Grounded || len(result.Issues) != 1 || calls != 1 {
		t.Fatalf("unresolved claim was dropped: %+v calls=%d err=%v", result, calls, err)
	}
}

func TestNVDPromptDoesNotApplyToOtherSourcesOrStages(t *testing.T) {
	for _, tc := range []struct{ source, stage string }{{"other", "merge_delta_grounding"}, {"nvd", "claim_evidence_grounding"}, {"nvd", ""}} {
		calls := 0
		client := referenceTestLLM{respond: func(_ context.Context, _, system string, _ *llm.Schema, out any) error {
			calls++
			if system != groundingClaimsSystem {
				t.Fatalf("unexpected prompt for %v", tc)
			}
			return llm.DecodeStructured(`{"issues":[]}`, out)
		}}
		item := scraper.RawItem{Source: tc.source, Content: "Example"}
		ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{Stage: tc.stage})
		result, err := NewGroundingChecker(client).CheckMergeDelta(ctx, item, &ExtractionResult{AffectedProducts: []string{"Example"}})
		if err != nil || result == nil || !result.Grounded || calls != 1 {
			t.Fatalf("%v: %+v %v", tc, result, err)
		}
	}
}

func TestExistingNVDMergeHoldDoesNotBuyNewCheck(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := seedMergeReview(t, db)
	item.Source = "nvd"
	item.SourceID = "nvd:CVE-2026-9999"
	item.Revision = item.ContentRevision()
	calls := 0
	client := referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error {
		calls++
		return errors.New("unexpected paid check")
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	target, err := p.mergeTargetKey("draft-existing")
	if err != nil {
		t.Fatal(err)
	}
	state := processingCandidate{Item: item, Extraction: &ExtractionResult{AffectedOS: []string{"Windows"}}, MergeDraftID: "draft-existing", MergeTargetKey: target, ReviewHold: true, Issues: []string{"summary: unsupported claim"}, PolicyKey: p.processingPolicyKey(), EvidenceKey: p.processingKey(item), PinnedInput: item.EvidenceRevision()}
	payload, err := yaml.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.PutProcessingCheckpoint(storage.ProcessingCheckpoint{SourceID: item.SourceID, InputKey: p.processingInputKey(item), Payload: string(payload), RetryAt: time.Time{}}); err != nil {
		t.Fatal(err)
	}
	err = p.mergeIntoDraft(context.Background(), "draft-existing", state.Extraction, item)
	if !errors.Is(err, errMergeReviewRequired) || calls != 0 {
		t.Fatalf("hold changed or called model: calls=%d err=%v", calls, err)
	}
	for i := 0; i < 2; i++ {
		if err = p.processItem(context.Background(), item); err != nil || calls != 0 {
			t.Fatalf("ordinary intake replayed held work: iteration=%d calls=%d err=%v", i, calls, err)
		}
	}
	// The batch intake planner must also skip already checkpointed holds.
	fake := &pipelinePrefetchFake{answers: map[llm.Request]string{}}
	p.quality = NewQualityGate(fake, 1)
	p.extractor = NewThreatExtractor(fake)
	published := 0
	if err = p.processBatchChunk(context.Background(), []scraper.RawItem{item}, &published); err != nil || calls != 0 || fake.live != 0 || len(fake.batches) != 0 {
		t.Fatalf("batch intake replayed held work: calls=%d live=%d batches=%d err=%v", calls, fake.live, len(fake.batches), err)
	}
}

// pinnedPolicyDigest is the processing policy with the default Config. A change
// of a prompt, a schema or a model that it covers makes every item in progress
// start again. Change it on purpose only, and say so in the changelog.
const pinnedPolicyDigest = "41ca8d1d118038742a2150f6b7e2b4a3ec9693ab2854585116f6535d53b2dc9f"

func TestNVDMergePromptKeepsLegacyProcessingPolicyKey(t *testing.T) {
	if got := New(Config{}).processingPolicyKey(); got != pinnedPolicyDigest {
		t.Fatalf("existing checkpoints would be invalidated: got %s", got)
	}
}
