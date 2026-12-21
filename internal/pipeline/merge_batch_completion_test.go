package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// No network is used: collect a real structured request and retain the exact
// terminal envelope under the key the caller reserved. Dummy ADC only lets
// the production batch client initialize; no flush or provider POST is made.
type mergeCompletionStore struct {
	*storage.DB
	lastRead string
}

func (s *mergeCompletionStore) GetLLMCache(key string) (string, bool, error) {
	s.lastRead = key
	return s.DB.GetLLMCache(key)
}

func mergeCompletionPipeline(t *testing.T, db *storage.DB, model, policy string) (*Pipeline, *mergeCompletionStore) {
	t.Helper()
	client := shutdownStageLLM{generateJSON: func(_ context.Context, prompt, system string, out any) error {
		switch system {
		case qualitySystemPrompt:
			*out.(*QualityScore) = QualityScore{Credibility: 5, Actionability: 5, Novelty: 5}
			return nil
		case extractionSystemPrompt:
			*out.(*ExtractionResult) = ExtractionResult{CVEs: []string{"CVE-2026-9999"}, AffectedVendors: []string{"Acme"}, AffectedProducts: []string{"WidgetServer"}, AffectedOS: []string{"Windows Server 2022"}}
			return nil
		case mergeRelevanceSystemPrompt:
		default:
			t.Fatalf("unexpected online model call: %s", system)
		}
		os := "Windows Server 2022"
		if strings.Contains(prompt, "Ubuntu 24.04") {
			os = "Ubuntu 24.04"
		}
		return llm.DecodeStructured(`{"merge":true,"reference_relevant":true,"poc_relevant":false,"cves":["CVE-2026-9999"],"affected_vendors":["Acme"],"affected_products":["WidgetServer"],"affected_os":["`+os+`"],"reason":"Same product."}`, out)
	}}
	batch, err := llm.NewVertexBatch("test-project", "eu", model, "test-bucket", time.Millisecond, time.Second, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	store := &mergeCompletionStore{DB: db}
	wrapped := llm.NewPrefetchClient(llm.NewCachedClient(client, model, store, quietLogger()), batch, 100, quietLogger())
	p := New(Config{DB: db, LLMClient: wrapped, Logger: quietLogger(), ProcessingPolicy: policy})
	p.cveVerifier.cache["CVE-2026-9999"] = &CVEMeta{Exists: true, Verification: CVEVerification{Status: "verified", Source: "cve_program"}, CachedAt: time.Now(), CNAChecked: true}
	return p, store
}

func retainMergeCompletion(t *testing.T, db *storage.DB, item scraper.RawItem, model, key, report string) {
	t.Helper()
	artifact := map[string]any{"version": 1, "model": model, "request_key": key, "source_id": item.SourceID,
		"response": map[string]any{"candidates": []any{map[string]any{"content": map[string]any{"role": "model", "parts": []any{map[string]any{"text": report}}}, "finishReason": "STOP"}}}}
	raw, err := json.Marshal(artifact)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PutLLMCache(key, string(raw)); err != nil {
		t.Fatal(err)
	}
}

func useOfflineBatchCredentials(t *testing.T) {
	t.Helper()
	credentials := filepath.Join(t.TempDir(), "dummy-adc.json")
	if err := os.WriteFile(credentials, []byte(`{"type":"authorized_user","client_id":"offline-test","client_secret":"offline-test","refresh_token":"offline-test"}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credentials)
}

// Failure modes: an unrelated target reference abandons a paid completion;
// positive or negative results cross actual claim/evidence/model boundaries;
// or replay skips normal relevance/delta checks and mutates an unsupported
// target. Assertions inspect the real retained artifact and canonical draft.
func TestMergeBatchCompletionSurvivesOnlyUnchangedGroundingInput(t *testing.T) {
	useOfflineBatchCredentials(t)
	for _, verdict := range []string{"accepted", "rejected"} {
		for _, change := range []string{"unrelated target", "claims", "evidence", "source identity", "model", "policy"} {
			t.Run(verdict+"/"+change, func(t *testing.T) {
				db := mustOpenTestDB(t)
				defer db.Close()
				item := seedMergeReview(t, db)
				const model = "offline-model"
				p, store := mergeCompletionPipeline(t, db, model, "policy-one")
				extraction := &ExtractionResult{CVEs: []string{"CVE-2026-9999"}, AffectedVendors: []string{"Acme"}, AffectedProducts: []string{"WidgetServer"}, AffectedOS: []string{"Windows Server 2022"}}
				ctx, _ := llm.WithStructuredBatch(llm.WithCallMetadata(context.Background(), llm.CallMetadata{SourceID: item.SourceID}))
				err := p.mergeIntoDraft(ctx, "draft-existing", cloneExtraction(extraction), item)
				var pending *llm.PendingBatchError
				if !errors.As(err, &pending) || len(pending.Keys) != 1 {
					t.Fatalf("merge did not reserve a real structured request: %v", err)
				}
				key := store.lastRead
				report := `{"issues":[]}`
				if verdict == "rejected" {
					report = `{"issues":[{"kind":"unsupported_claim","field":"affected_os","brief_quote":"Windows Server 2022","reason":"The source does not establish this operating system."}]}`
				}
				retainMergeCompletion(t, db, item, model, key, report)
				draft, err := db.GetDraft("draft-existing")
				if err != nil {
					t.Fatal(err)
				}
				changed := draft.BriefYAML + "\nreferences: [https://vendor.example/unrelated-update]\n"
				if err := db.UpdateDraftYAML("draft-existing", changed); err != nil {
					t.Fatal(err)
				}
				nextModel, nextPolicy := model, "policy-one"
				switch change {
				case "claims":
					extraction.AffectedOS = []string{"Ubuntu 24.04"}
				case "evidence":
					item.Content += " Corrected source evidence."
				case "source identity":
					item.SourceID += ":other"
				case "model":
					nextModel = "different-offline-model"
				case "policy":
					nextPolicy = "policy-two"
				}
				p, store = mergeCompletionPipeline(t, db, nextModel, nextPolicy)
				ctx, _ = llm.WithStructuredBatch(llm.WithCallMetadata(context.Background(), llm.CallMetadata{SourceID: item.SourceID}))
				err = p.mergeIntoDraft(ctx, "draft-existing", cloneExtraction(extraction), item)
				if change != "unrelated target" {
					if !errors.As(err, &pending) || len(pending.Keys) != 1 || store.lastRead == key {
						t.Fatalf("changed %s reused an unrelated completion: %v", change, err)
					}
				} else if verdict == "accepted" {
					if err != nil {
						t.Fatalf("identical grounding input abandoned its accepted completion: %v", err)
					}
				} else if !errors.Is(err, errMergeReviewRequired) || errors.As(err, &pending) {
					t.Fatalf("identical grounding input abandoned its rejected completion: %v", err)
				}
				after, err := db.GetDraft("draft-existing")
				if err != nil {
					t.Fatal(err)
				}
				if verdict == "accepted" && change == "unrelated target" {
					if !strings.Contains(after.BriefYAML, "Windows Server 2022") || !strings.Contains(after.BriefYAML, "https://vendor.example/unrelated-update") {
						t.Fatalf("accepted replay lost the applied delta or concurrent target update: %s", after.BriefYAML)
					}
				} else if after.BriefYAML != changed {
					t.Fatal("pending or rejected grounding changed the canonical brief")
				}
			})
		}
	}
}

// A target-only edit must preserve the pending ordinal, including through the
// polling caller's checkpoint invalidation path. Otherwise a completed later
// round is abandoned or an earlier terminal failure is replayed instead.
func TestLaterMergeBatchCompletionSurvivesTargetChange(t *testing.T) {
	useOfflineBatchCredentials(t)
	for _, attempt := range []int{2, 3} {
		for _, caller := range []string{"direct", "polling"} {
			for _, verdict := range []string{"accepted", "rejected"} {
				t.Run(fmt.Sprintf("attempt %d/%s/%s", attempt, caller, verdict), func(t *testing.T) {
					db := mustOpenTestDB(t)
					defer db.Close()
					item := seedMergeReview(t, db)
					const model = "offline-model"
					p, store := mergeCompletionPipeline(t, db, model, "policy-one")
					p.maxGroundingAttempts = 3
					extraction := &ExtractionResult{CVEs: []string{"CVE-2026-9999"}, AffectedVendors: []string{"Acme"}, AffectedProducts: []string{"WidgetServer"}, AffectedOS: []string{"Windows Server 2022"}}
					var pending *llm.PendingBatchError
					key := ""
					for round := 1; round <= attempt; round++ {
						ctx, _ := llm.WithStructuredBatch(llm.WithCallMetadata(context.Background(), llm.CallMetadata{SourceID: item.SourceID}))
						if err := p.mergeIntoDraft(ctx, "draft-existing", cloneExtraction(extraction), item); !errors.As(err, &pending) {
							t.Fatalf("round %d did not reserve grounding: %v", round, err)
						}
						key = store.lastRead
						_, state, _ := pendingCheckpoint(t, db, item.SourceID)
						if state.MergeAttempts != round || !state.MergeBatchPending {
							t.Fatalf("round %d was not reserved: %+v", round, state)
						}
						if round == attempt {
							break
						}
						// Retain a real malformed output and let the normal caller
						// consume the failed round before reserving its successor.
						retainMergeCompletion(t, db, item, model, key, "not JSON")
						if err := p.mergeIntoDraft(ctx, "draft-existing", cloneExtraction(extraction), item); !errors.Is(err, errMergeRelevanceUnavailable) || errors.As(err, &pending) {
							t.Fatalf("round %d failure did not consume the reservation: %v", round, err)
						}
						expireClaimRetry(t, db, item.SourceID)
					}
					report := `{"issues":[]}`
					if verdict == "rejected" {
						report = `{"issues":[{"kind":"unsupported_claim","field":"affected_os","brief_quote":"Windows Server 2022","reason":"The source does not establish this operating system."}]}`
					}
					retainMergeCompletion(t, db, item, model, key, report)
					draft, err := db.GetDraft("draft-existing")
					if err != nil {
						t.Fatal(err)
					}
					changed := draft.BriefYAML + "\nreferences: [https://vendor.example/unrelated-update]\n"
					if err := db.UpdateDraftYAML(draft.ID, changed); err != nil {
						t.Fatal(err)
					}
					p, store = mergeCompletionPipeline(t, db, model, "policy-one")
					p.maxGroundingAttempts = 3
					ctx, _ := llm.WithStructuredBatch(llm.WithCallMetadata(context.Background(), llm.CallMetadata{SourceID: item.SourceID}))
					if caller == "polling" {
						err = p.processItem(ctx, item)
					} else {
						err = p.mergeIntoDraft(ctx, draft.ID, cloneExtraction(extraction), item)
					}
					if errors.As(err, &pending) || store.lastRead != key {
						t.Fatalf("unrelated edit abandoned reserved round %d: old key=%s new key=%s err=%v", attempt, key, store.lastRead, err)
					}
					if verdict == "accepted" {
						if err != nil {
							t.Fatalf("accepted completion was not consumed: %v", err)
						}
					} else {
						if caller == "direct" && !errors.Is(err, errMergeReviewRequired) || caller == "polling" && err != nil {
							t.Fatalf("rejected completion was not retained: %v", err)
						}
						_, state, _ := pendingCheckpoint(t, db, item.SourceID)
						if !state.ReviewHold || state.MergeAttempts != attempt {
							t.Fatalf("rejected round %d lost its terminal review: %+v", attempt, state)
						}
					}
					after, err := db.GetDraft(draft.ID)
					if err != nil {
						t.Fatal(err)
					}
					if verdict == "accepted" {
						if !strings.Contains(after.BriefYAML, "Windows Server 2022") || !strings.Contains(after.BriefYAML, "https://vendor.example/unrelated-update") {
							t.Fatal("accepted completion lost the delta or concurrent reference")
						}
					} else if after.BriefYAML != changed {
						t.Fatal("rejected completion changed the canonical brief")
					}
				})
			}
		}
	}
}
