package pipeline

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

func retainGroundingManifest(t *testing.T, db *storage.DB, p *Pipeline, state processingCandidate, reference string) string {
	t.Helper()
	scope, ok := p.groundingScopeDigest(state)
	if !ok {
		t.Fatal("invalid fixture scope")
	}
	suffix := "/initial"
	if state.GroundingDeferredStage == "grounding_recheck" {
		suffix = "/recheck"
	}
	req := llm.Request{Prompt: "retained checker request", System: groundingSystem, JSON: true, Structured: true, Schema: groundingReportSchema,
		Metadata: llm.CallMetadata{SourceID: state.Item.SourceID, Stage: state.GroundingDeferredStage}, Scope: "grounding:" + state.GroundingDeferredReservation + ":" + scope + suffix}
	key, _ := llm.RequestIdentity("fixture-model", req)
	data, err := json.Marshal(map[string]any{"version": 1, "model": "fixture-model", "source_id": state.Item.SourceID, "request": req})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PutLLMCache(key, string(data)); err != nil {
		t.Fatal(err)
	}
	if err := db.PutBatchJob([]string{key}, reference); err != nil {
		t.Fatal(err)
	}
	return key
}

func TestPendingSchedulingPreservesOwningReviewAndUnrelatedRound(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprint(shared), func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			review := &llm.BatchReviewError{Reason: "terminal_output_unavailable", Pending: &llm.PendingBatchError{Keys: []string{"held"}}}
			var pending error = review
			if shared {
				pending = &llm.PendingBatchError{Keys: []string{"running", "held"}, Cause: errors.Join(review, &llm.PendingBatchError{Keys: []string{"running"}})}
			}
			client := referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error { return pending }}
			p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
			item := structuredWaveCandidate(t, p, "review-owner", "Harbor")
			ctx, _ := llm.WithStructuredBatch(context.Background())
			if err := p.Process(ctx, []scraper.RawItem{item}); err != nil {
				t.Fatal(err)
			}
			cp, _, _ := pendingCheckpoint(t, db, item.SourceID)
			if cp.RetryAt.IsZero() == shared {
				t.Fatalf("review ownership scheduling wrong: shared=%v retry=%v", shared, cp.RetryAt)
			}
		})
	}
	t.Run("live_then_owning_review_in_one_chunk", func(t *testing.T) {
		db := mustOpenTestDB(t)
		defer db.Close()
		calls := 0
		client := referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error {
			calls++
			pending := &llm.PendingBatchError{Keys: []string{"same-request"}}
			if calls == 1 {
				return pending
			}
			return &llm.BatchReviewError{Reason: "terminal_output_unavailable", Pending: pending}
		}}
		p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
		item := structuredWaveCandidate(t, p, "live-to-review", "Harbor")
		ctx, _ := llm.WithStructuredBatch(context.Background())
		published := 0
		work := newStructuredBatchWork(p, &published)
		if err := work.process(ctx, []scraper.RawItem{item}); err != nil {
			t.Fatal(err)
		}
		if err := work.resume(ctx, func(context.Context, func(llm.Request) bool) bool { return calls == 1 }); err != nil {
			t.Fatal(err)
		}
		if _, scheduled := work.scheduling[item.SourceID]; scheduled {
			t.Fatal("earlier live snapshot survived this request's terminal review hold")
		}
	})
}

func TestNormalPipelineSchedulesPendingRuleAndClaimCheckpoints(t *testing.T) {
	for _, stage := range []string{"rule", "claim"} {
		t.Run(stage, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			var client llm.Client
			var item scraper.RawItem
			if stage == "claim" {
				client = &claimRetryLLM{claimErr: &llm.PendingBatchError{Keys: []string{"retained-claim"}}}
				item = claimRetryItem()
			} else {
				client = referenceTestLLM{respond: func(_ context.Context, _, system string, _ *llm.Schema, _ any) error {
					if system != ruleRepairSystemPrompt {
						t.Fatal("unexpected rule stage")
					}
					return &llm.PendingBatchError{Keys: []string{"retained-rule"}}
				}}
				item = scraper.RawItem{SourceID: "batch:rule", Source: "research", URL: "https://vendor.example/windows", Title: "Windows rule", Content: strings.Repeat("Windows process creation telemetry. ", 10), Enriched: true}
			}
			p := New(Config{DB: db, LLMClient: client, Logger: quietLogger(), QualityThreshold: 1})
			if stage == "rule" {
				if err := p.saveCandidate(p.processingInputKey(item), processingCandidate{Item: item, BriefYAML: repairBrief, Score: 5, Confidence: 1}, time.Time{}); err != nil {
					t.Fatal(err)
				}
			}
			ctx, _ := llm.WithStructuredBatch(context.Background())
			if err := p.Process(ctx, []scraper.RawItem{item}); err != nil {
				t.Fatal(err)
			}
			cp, state, _ := pendingCheckpoint(t, db, item.SourceID)
			if cp.RetryAt.IsZero() || time.Until(cp.RetryAt) > time.Second {
				t.Fatalf("new pending %s checkpoint lacks immediate due marker: %v", stage, cp.RetryAt)
			}
			if stage == "rule" && (state.RuleRepairReservation == "" || state.GroundingAttemptCount != 0) {
				t.Fatal("pending rule spent grounding round or lost reservation")
			}
			if stage == "claim" && (state.ClaimAssessment == nil || state.ClaimAssessment.Outcome != "pending" || state.ClaimAssessment.Attempts != 1) {
				t.Fatal("pending claim spent another assessment")
			}
		})
	}
}

func groundingQueueItems(t *testing.T, db *storage.DB, limit int) []scraper.RawItem {
	t.Helper()
	queued, err := db.NextIngestionCandidates(limit)
	if err != nil {
		t.Fatal(err)
	}
	items := make([]scraper.RawItem, 0, len(queued))
	for _, candidate := range queued {
		var item scraper.RawItem
		if err := json.Unmarshal([]byte(candidate.Payload), &item); err != nil {
			t.Fatal(err)
		}
		items = append(items, item)
	}
	return items
}

// The independent expectation is service on the next normal queue delivery,
// even when a full rotation would take twenty passes. A pending provider call
// spends one reservation, keeps its exact request, and is never an outage.
func TestPaidGroundingResumesThroughIngestionAheadOfEditorialHolds(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("persisted_zero_retry_%v", legacy), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "resume.db")
			db, err := storage.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			complete := false
			var requests []string
			client := referenceTestLLM{respond: func(ctx context.Context, prompt, system string, schema *llm.Schema, out any) error {
				if _, ok := out.(*groundingReport); !ok {
					t.Fatalf("unexpected model boundary %T", out)
				}
				schemaJSON, err := json.Marshal(schema)
				if err != nil {
					t.Fatal(err)
				}
				requests = append(requests, system+"\x00"+prompt+"\x00"+string(schemaJSON))
				if !complete {
					return &llm.PendingBatchError{Keys: []string{"existing-paid-request"}}
				}
				return nil
			}}
			cfg := Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 1, RetryBackoff: time.Hour}
			p := New(cfg)
			var queued []storage.IngestionCandidate
			for i := 0; i < 4000; i++ {
				item := scraper.RawItem{SourceID: fmt.Sprintf("hold:%04d", i), Source: "cisa", Enriched: true}
				if err := p.saveCandidate(p.processingInputKey(item), processingCandidate{Item: item, ReviewHold: true}, time.Time{}); err != nil {
					t.Fatal(err)
				}
				payload, _ := json.Marshal(item)
				queued = append(queued, storage.IngestionCandidate{SourceID: item.SourceID, Source: item.Source, Revision: item.ContentRevision(), Payload: string(payload)})
			}
			target := structuredWaveCandidate(t, p, "zz:paid", "Harbor")
			payload, _ := json.Marshal(target)
			queued = append(queued, storage.IngestionCandidate{SourceID: target.SourceID, Source: target.Source, Revision: target.ContentRevision(), Payload: string(payload)})
			if err := db.CommitIngestion("", time.Time{}, queued); err != nil {
				t.Fatal(err)
			}
			if err := db.PutBatchJob([]string{"existing-paid-request"}, "retained-provider-reference"); err != nil {
				t.Fatal(err)
			}
			ctx, _ := llm.WithStructuredBatch(context.Background())
			if err := p.Process(ctx, groundingQueueItems(t, db, len(queued))); err != nil {
				t.Fatal(err)
			}
			cp, state, _ := pendingCheckpoint(t, db, target.SourceID)
			if state.GroundingAttemptCount != 1 || state.GroundingDeferredReservation == "" {
				t.Fatalf("pending reservation lost: %+v", state)
			}
			if !legacy && cp.RetryAt.IsZero() {
				t.Fatal("normal pending grounding has no due-retry scheduling marker")
			}
			if legacy {
				retainGroundingManifest(t, db, p, state, "retained-provider-reference")
				cp.RetryAt = time.Time{}
				if err := db.PutProcessingCheckpoint(*cp); err != nil {
					t.Fatal(err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
				db, err = storage.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				cfg.DB = db
				p = New(cfg)
				if err := p.Process(ctx, groundingQueueItems(t, db, 200)); err != nil {
					t.Fatal(err)
				}
				repaired, _, _ := pendingCheckpoint(t, db, target.SourceID)
				if repaired.RetryAt.IsZero() {
					t.Fatal("persisted paid pending checkpoint was not made due through normal Process")
				}
				if repaired.Payload != cp.Payload || repaired.InputKey != cp.InputKey {
					t.Fatal("legacy scheduling changed retained paid payload or source identity")
				}
				cp = repaired
			}
			if delay := time.Until(cp.RetryAt); delay > 0 {
				if delay > time.Second {
					t.Fatalf("pending work received a penalty backoff: %s", delay)
				}
				time.Sleep(delay + time.Millisecond)
			}
			complete = true
			next := groundingQueueItems(t, db, 200)
			found := false
			for _, item := range next {
				found = found || item.SourceID == target.SourceID
			}
			if !found {
				t.Fatal("completed paid grounding waited behind 4000 editorial holds instead of next delivery")
			}
			if err := p.Process(ctx, next); err != nil {
				t.Fatal(err)
			}
			if seen, err := db.HasSeen(target.SourceID); err != nil || !seen {
				t.Fatalf("paid result did not complete normal pipeline: seen=%v err=%v", seen, err)
			}
			if len(requests) != 2 || requests[0] != requests[1] {
				t.Fatalf("pending resumption changed/bought request: calls=%d", len(requests))
			}
			if ref, ok, err := db.GetBatchJob("existing-paid-request"); err != nil || !ok || ref != "retained-provider-reference" {
				t.Fatalf("paid reference changed: %q %v %v", ref, ok, err)
			}
			summary, err := db.ProcessingSummary(time.Now().Add(-time.Hour))
			if err != nil || summary.GroundingUnavailable != 0 {
				t.Fatalf("pending work charged an outage: %+v %v", summary, err)
			}
			t.Logf("4000 held checkpoints; next delivery=%d; identical grounding calls=%d; outage count=%d", len(next), len(requests), summary.GroundingUnavailable)
		})
	}
}

// Recovery may change only the timestamp of a valid retained reservation. More
// than two pages proves mutations cannot skip rows through OFFSET pagination.
func TestLegacyPaidGroundingSchedulingIsNarrowPagedAndRetryable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p := New(Config{DB: db, LLMClient: noopLLM{}, Logger: quietLogger()})
	var eligible []string
	unchanged := map[string]storage.ProcessingCheckpoint{}
	for i := 0; i < 209; i++ {
		id := fmt.Sprintf("legacy:%04d", i)
		structuredWaveCandidate(t, p, id, "Harbor")
		cp, state, _ := pendingCheckpoint(t, db, id)
		count, reserved, err := db.ReserveGroundingAttemptWithinLimit(id, p.maxGroundingAttempts)
		if err != nil || !reserved {
			t.Fatalf("reservation: %v %v", reserved, err)
		}
		token, err := db.GroundingAttemptToken(id, count)
		if err != nil {
			t.Fatal(err)
		}
		state.GroundingAttemptCount, state.GroundingDeferredReservation, state.GroundingDeferredStage = count, token, "grounding"
		state.GroundingDeferredInputDigest = p.groundingInputDigest(state)
		state.GroundingDeferredScopeDigest = state.GroundingDeferredInputDigest
		retry := time.Time{}
		validManifestState := state
		switch i {
		case 0:
			state.ReviewHold = true
		case 1:
			retry = time.Now().Add(time.Hour)
		case 2:
			state.PolicyKey = "other-policy"
		case 3:
			state.Item.SourceID = "other-source"
		case 4:
			state.GroundingDeferredReservation = "other-reservation"
		case 5:
			state.GroundingDeferredStage = "other-stage"
		case 6:
			state.BriefYAML = ""
		case 7:
			state.GroundingFailure = &processingGroundingFailure{Kind: "editorial-hold"}
		case 8:
			state.GroundingDeferredScopeDigest = "mismatched-scope"
		case 17:
			cp.InputKey = "mismatched-input-key"
		case 18:
			state.GroundingDeferredInputDigest = ""
		case 19:
			state.GroundingDeferredScopeDigest = ""
		case 20:
			state.GroundingDeferredInputDigest = "malformed"
		case 21:
			state.GroundingDeferredInputDigest = strings.Repeat("a", 64)
		}
		if i != 9 {
			reference := "retained-provider-reference"
			if i == 10 {
				reference = "review:terminal_output_unavailable:retained-provider-reference"
			}
			if i == 11 {
				validManifestState.Item.SourceID = "other-request-owner"
				validManifestState.GroundingDeferredInputDigest = p.groundingInputDigest(validManifestState)
				validManifestState.GroundingDeferredScopeDigest = validManifestState.GroundingDeferredInputDigest
			}
			if i == 12 {
				validManifestState.GroundingDeferredReservation = "other-scope"
			}
			if i == 13 {
				reference = "abandoned:retained-provider-reference"
			}
			if i == 14 {
				validManifestState.GroundingDeferredStage = "other-stage"
			}
			key := retainGroundingManifest(t, db, p, validManifestState, reference)
			if i == 15 {
				if err := db.PutLLMCache(key, "[malformed"); err != nil {
					t.Fatal(err)
				}
			}
			if i == 16 {
				raw, _, _ := db.GetLLMCache(key)
				if err := db.PutLLMCache("mismatched-persistent-key", raw); err != nil {
					t.Fatal(err)
				}
				if err := db.PutBatchJob([]string{"mismatched-persistent-key"}, reference); err != nil {
					t.Fatal(err)
				}
				if err := db.DeleteBatchJob([]string{key}); err != nil {
					t.Fatal(err)
				}
			}
		}
		bytes, err := yaml.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		cp.Payload, cp.RetryAt = string(bytes), retry.UTC()
		if err := db.PutProcessingCheckpoint(*cp); err != nil {
			t.Fatal(err)
		}
		if i < 22 {
			unchanged[id] = *cp
		} else {
			eligible = append(eligible, id)
		}
	}
	malformed := storage.ProcessingCheckpoint{SourceID: "malformed", InputKey: "preserved", Payload: "[invalid"}
	if err := db.PutProcessingCheckpoint(malformed); err != nil {
		t.Fatal(err)
	}
	unchanged[malformed.SourceID] = malformed
	// A transient write failure must not permanently consume a once-only repair.
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`CREATE TRIGGER fail_schedule BEFORE UPDATE ON processing_checkpoints BEGIN SELECT RAISE(FAIL, 'transient schedule failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := p.Process(context.Background(), nil); err == nil {
		t.Error("legacy scheduling write failure was swallowed")
	}
	if _, err := raw.Exec(`DROP TRIGGER fail_schedule`); err != nil {
		t.Fatal(err)
	}
	if err := p.Process(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	for _, id := range eligible {
		cp, _, _ := pendingCheckpoint(t, db, id)
		if cp.RetryAt.IsZero() {
			t.Fatalf("keyset recovery skipped eligible checkpoint %s", id)
		}
		unchanged[id] = *cp
	}
	if err := p.Process(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	for id, before := range unchanged {
		after, err := db.GetProcessingCheckpoint(id)
		if err != nil || after == nil || !reflect.DeepEqual(before, *after) {
			t.Fatalf("non-pending/already scheduled checkpoint rewritten: %s err=%v", id, err)
		}
	}
	t.Logf("eligible=%d; excluded=%d; transient recovery retried; second pass byte-identical", len(eligible), len(unchanged)-len(eligible))
}

func TestReviewColdRestartSchedulesPaidCVEPrimaryEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cold-primary.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	cfg := Config{DB: db, LLMClient: noopLLM{}, Logger: quietLogger()}
	warm := New(cfg)
	item := scraper.RawItem{SourceID: "nvd:CVE-2099-4001", Source: "nvd", Title: "Example Harbor CVE-2099-4001", Content: syntheticCompletenessSource, Enriched: true}
	warm.cveVerifier.cache["CVE-2099-4001"] = &CVEMeta{Exists: true, Verification: CVEVerification{Status: "verified", Source: "cve_program"}, CNAFacts: []cnaSourceFact{{CVEID: "CVE-2099-4001", Product: "Example Harbor", Kind: "solution", Text: "Update Example Harbor to 2.4."}}}
	state := processingCandidate{Item: item, BriefYAML: syntheticIncompleteBrief, PolicyKey: warm.processingPolicyKey(), EvidenceKey: warm.processingKey(item)}
	count, reserved, err := db.ReserveGroundingAttemptWithinLimit(item.SourceID, warm.maxGroundingAttempts)
	if err != nil || !reserved {
		t.Fatalf("reserve: %v %v", reserved, err)
	}
	token, err := db.GroundingAttemptToken(item.SourceID, count)
	if err != nil {
		t.Fatal(err)
	}
	state.GroundingAttemptCount, state.GroundingDeferredReservation, state.GroundingDeferredStage = count, token, "grounding"
	state.GroundingDeferredInputDigest = warm.groundingInputDigest(state)
	state.GroundingDeferredScopeDigest = state.GroundingDeferredInputDigest
	if err := warm.saveCandidate(warm.processingInputKey(item), state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	retainGroundingManifest(t, db, warm, state, "projects/p/locations/eu/batchPredictionJobs/paid")
	before, _, _ := pendingCheckpoint(t, db, item.SourceID)
	var queued []storage.IngestionCandidate
	for i := 0; i < 4000; i++ {
		held := scraper.RawItem{SourceID: fmt.Sprintf("hold:%04d", i), Source: "cisa", Enriched: true}
		if err := warm.saveCandidate(warm.processingInputKey(held), processingCandidate{Item: held, ReviewHold: true}, time.Time{}); err != nil {
			t.Fatal(err)
		}
		payload, _ := json.Marshal(held)
		queued = append(queued, storage.IngestionCandidate{SourceID: held.SourceID, Source: held.Source, Revision: held.ContentRevision(), Payload: string(payload)})
	}
	payload, _ := json.Marshal(item)
	queued = append(queued, storage.IngestionCandidate{SourceID: item.SourceID, Source: item.Source, Revision: item.ContentRevision(), Payload: string(payload)})
	if err := db.CommitIngestion("", time.Time{}, queued); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DB = db
	cold := New(cfg)
	if len(cold.cveVerifier.cache) != 0 {
		t.Fatal("restart fixture must have no process-local primary evidence")
	}
	first := groundingQueueItems(t, db, 200)
	for _, candidate := range first {
		if candidate.SourceID == item.SourceID {
			t.Fatal("target must initially wait behind held rotation")
		}
	}
	if err := cold.Process(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	cp, _, _ := pendingCheckpoint(t, db, item.SourceID)
	if cp.RetryAt.IsZero() {
		t.Fatal("exact paid checkpoint with CNA evidence was skipped by cold startup recovery")
	}
	if before.Payload != cp.Payload || before.InputKey != cp.InputKey {
		t.Fatal("cold scheduling rewrote candidate/request identity")
	}
	if delay := time.Until(cp.RetryAt); delay > 0 {
		time.Sleep(delay + time.Millisecond)
	}
	next := groundingQueueItems(t, db, 200)
	found := false
	for _, candidate := range next {
		found = found || candidate.SourceID == item.SourceID
	}
	if !found {
		t.Fatal("cold CNA paid checkpoint missed next normal queue delivery behind 4000 holds")
	}
	if len(cold.cveVerifier.cache) != 0 {
		t.Fatal("scheduling populated transient primary evidence")
	}
	t.Logf("cold CNA restart; 4000 held checkpoints; next delivery=%d; retained payload unchanged", len(next))
}
