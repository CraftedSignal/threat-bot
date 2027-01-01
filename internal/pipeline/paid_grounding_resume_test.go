package pipeline

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// requirePaidResumeHoldRows checks the large synthetic queue independently of
// its insertion path. Real paid checkpoints and their request ownership are
// still created and consumed only through the normal pipeline/storage APIs.
func requirePaidResumeHoldRows(t *testing.T, path string, p *Pipeline) {
	t.Helper()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	rows, err := raw.Query("SELECT source_id FROM processing_checkpoints WHERE source_id LIKE 'hold:%' ORDER BY source_id")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf("hold:%04d", count); id != want {
			t.Fatalf("held queue source %d=%q, want %q", count, id, want)
		}
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if count != 4000 {
		t.Fatalf("held queue has %d checkpoints, want 4000", count)
	}
	control, err := storage.Open(filepath.Join(t.TempDir(), "hold-control.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = control.Close() }()
	canonical := &Pipeline{db: control, processingPolicy: p.processingPolicy}
	for _, id := range []string{"hold:0000", "hold:1999", "hold:3999"} {
		item := scraper.RawItem{SourceID: id, Source: "cisa", Enriched: true}
		if err := canonical.saveCandidate(canonical.processingInputKey(item), processingCandidate{Item: item, ReviewHold: true}, time.Time{}); err != nil {
			t.Fatal(err)
		}
		want, err := control.GetProcessingCheckpoint(id)
		if err != nil {
			t.Fatal(err)
		}
		got, err := p.db.GetProcessingCheckpoint(id)
		if err != nil || got == nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("held fixture differs from canonical saved candidate: id=%s err=%v", id, err)
		}
	}
}

// seedPaidResumeEditorialHolds commits only inert synthetic editorial holds in
// one durable transaction. The paid target and every operation under test keep
// using the real pipeline/storage paths. This avoids 4000 unrelated WAL fsyncs.
func seedPaidResumeEditorialHolds(t *testing.T, path string, p *Pipeline) []storage.IngestionCandidate {
	t.Helper()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	raw.SetMaxOpenConns(1)
	var journal string
	var synchronous int
	if err := raw.QueryRow("PRAGMA journal_mode").Scan(&journal); err != nil {
		t.Fatal(err)
	}
	if err := raw.QueryRow("PRAGMA synchronous").Scan(&synchronous); err != nil {
		t.Fatal(err)
	}
	if journal != "wal" || synchronous != 2 {
		t.Fatalf("fixture must keep WAL/FULL durability: journal=%s synchronous=%d", journal, synchronous)
	}
	if _, err := raw.Exec("PRAGMA foreign_keys=ON"); err != nil {
		t.Fatal(err)
	}
	tx, err := raw.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare("INSERT INTO processing_checkpoints(source_id,input_key,payload,retry_at) VALUES(?,?,?,?)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stmt.Close() }()
	queued := make([]storage.IngestionCandidate, 0, 4000)
	for i := 0; i < 4000; i++ {
		item := scraper.RawItem{SourceID: fmt.Sprintf("hold:%04d", i), Source: "cisa", Enriched: true}
		state := processingCandidate{Item: item, ReviewHold: true, PolicyKey: p.processingPolicyKey(), EvidenceKey: p.processingKey(item)}
		checkpoint, err := yaml.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stmt.Exec(item.SourceID, p.processingInputKey(item), string(checkpoint), time.Time{}.UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		queued = append(queued, storage.IngestionCandidate{SourceID: item.SourceID, Source: item.Source, Revision: item.ContentRevision(), Payload: string(payload)})
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	requirePaidResumeHoldRows(t, path, p)
	return queued
}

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

// Failure cases: a typed parent result releases its own paid association before
// its evidence-correction child completes. The saved candidate keeps the parent
// grounding/recheck stage and exact scope. A cold queue must serve that live
// child promptly, while foreign ownership, review/tombstones and malformed
// manifests remain excluded. Recovery must preserve the payload/reservation,
// exact paid requests and references, attempts, and unavailable accounting.
func TestRetainedGroundingEvidenceChildResumesThroughNormalQueue(t *testing.T) {
	for _, parentStage := range []string{"grounding", "grounding_recheck"} {
		t.Run(parentStage, func(t *testing.T) {
			provider := &groundingScopeProvider{drives: groundingScopeInitialReadyDrive, uploads: map[string]json.RawMessage{}, jobs: map[string]groundingScopeJob{}}
			server := httptest.NewServer(provider)
			defer server.Close()
			target, _ := url.Parse(server.URL)
			oldTransport := http.DefaultTransport
			var paidRequests atomic.Int64
			redirect := groundingScopeTransport{oldTransport, target}
			http.DefaultTransport = enrichRoundTrip(func(req *http.Request) (*http.Response, error) {
				if strings.Contains(req.URL.Path, "/batchPredictionJobs") {
					paidRequests.Add(1)
				}
				return redirect.RoundTrip(req)
			})
			defer func() { http.DefaultTransport = oldTransport }()
			credentials := filepath.Join(t.TempDir(), "synthetic-adc.json")
			if err := os.WriteFile(credentials, []byte(`{"type":"authorized_user","client_id":"synthetic","client_secret":"synthetic","refresh_token":"synthetic"}`), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credentials)
			path := filepath.Join(t.TempDir(), "retained-child.db")
			db, err := storage.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			newPipeline := func() *Pipeline {
				batch, err := llm.NewVertexBatch("p", "eu", "gemini-test", "bkt", 5*time.Millisecond, 30*time.Second, quietLogger())
				if err != nil {
					t.Fatal(err)
				}
				batch.WithJobStore(db).WithDeferredPolling()
				client := llm.NewPrefetchClient(noopLLM{}, batch, 100, quietLogger()).WithCache("gemini-test", db)
				return New(Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 1, RetryBackoff: -time.Second})
			}
			warm := newPipeline()
			item := structuredWaveCandidate(t, warm, "child:"+parentStage, "Harbor")
			if parentStage == "grounding_recheck" {
				// Prepare through normal validation before arranging a retained
				// repaired-input checkpoint. No paid job exists at this boundary;
				// the real recheck and its child are submitted below.
				checker := warm.grounding.llm
				warm.grounding.llm = referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error {
					return &llm.PendingBatchError{Keys: []string{"prepared-recheck-input"}}
				}}
				if err := warm.Process(context.Background(), []scraper.RawItem{item}); err != nil {
					t.Fatal(err)
				}
				warm.grounding.llm = checker
				cp, state, _ := pendingCheckpoint(t, db, item.SourceID)
				state.GroundingDeferredStage = parentStage
				state.GroundingDeferredInputDigest = warm.groundingInputDigest(state)
				state.GroundingDeferredScopeDigest = state.GroundingDeferredInputDigest
				if err := warm.saveCandidate(cp.InputKey, state, time.Time{}); err != nil {
					t.Fatal(err)
				}
			}
			// Real PrefetchClient/VertexBatch/checker execution is redirected only
			// at the HTTP boundary. The parent completes; the child stays running.
			if err := warm.Process(context.Background(), []scraper.RawItem{item}); err != nil {
				t.Fatal(err)
			}
			cp, state, _ := pendingCheckpoint(t, db, item.SourceID)
			if state.GroundingDeferredStage != parentStage || state.GroundingDeferredReservation == "" || state.GroundingAttemptCount != 1 || state.GroundingFailure != nil {
				t.Fatalf("fixture did not retain its parent stage/reservation: %+v", state)
			}
			refs, err := db.ListBatchJobReferences()
			if err != nil || len(refs) != 1 {
				t.Fatalf("typed parent must release its association, leaving one live child: count=%d err=%v", len(refs), err)
			}
			childRef := refs[0]
			childRaw, exists, err := db.GetLLMCache(childRef.RequestKey)
			if err != nil || !exists {
				t.Fatal("missing real retained child manifest")
			}
			child, valid := llm.RetainedStructuredRequest(childRaw, childRef.RequestKey)
			suffix := "/initial"
			if parentStage == "grounding_recheck" {
				suffix = "/recheck"
			}
			parentScope := "grounding:" + state.GroundingDeferredReservation + ":" + state.GroundingDeferredScopeDigest + suffix
			if !valid || child.Metadata.SourceID != item.SourceID || child.Metadata.Stage != "grounding_evidence_repair" || child.Scope != parentScope {
				t.Fatalf("fixture must retain the exact parent scope with child attribution: valid=%v stage=%s", valid, child.Metadata.Stage)
			}
			provider.mu.Lock()
			parentJobs, childJobs := provider.initial, provider.evidence
			provider.mu.Unlock()
			if parentJobs != 1 || childJobs != 1 {
				t.Fatalf("fixture bought unexpected work: parents=%d children=%d", parentJobs, childJobs)
			}
			beforeRecoveryRequests := paidRequests.Load()
			// Model the older persisted checkpoint, changing scheduling alone.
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
			// Every invalid child retains the same genuine parent checkpoint.
			// Only its owned association changes in this isolated scratch DB.
			for _, invalid := range []string{"foreign-source", "foreign-scope", "foreign-stage", "review", "abandoned", "malformed-manifest", "invalid-key"} {
				t.Run(invalid, func(t *testing.T) {
					if err := db.DeleteBatchJob([]string{childRef.RequestKey}); err != nil {
						t.Fatal(err)
					}
					request := child
					reference := childRef.Reference
					switch invalid {
					case "foreign-source":
						request.Metadata.SourceID = "other-candidate"
					case "foreign-scope":
						request.Scope += "/other"
					case "foreign-stage":
						request.Metadata.Stage = "rule_repair"
					case "review":
						reference = "review:terminal_output_unavailable:" + reference
					case "abandoned":
						reference = "abandoned:" + reference
					}
					key, _ := llm.RequestIdentity("gemini-test", request)
					raw, err := json.Marshal(map[string]any{"version": 1, "model": "gemini-test", "source_id": request.Metadata.SourceID, "request": request})
					if err != nil {
						t.Fatal(err)
					}
					if invalid == "malformed-manifest" {
						raw = []byte("[invalid")
					}
					if invalid == "invalid-key" {
						key = "invalid-persistent-key"
					}
					if err := db.PutLLMCache(key, string(raw)); err != nil {
						t.Fatal(err)
					}
					if err := db.PutBatchJob([]string{key}, reference); err != nil {
						t.Fatal(err)
					}
					if err := newPipeline().Process(context.Background(), nil); err != nil {
						t.Fatal(err)
					}
					after, _, _ := pendingCheckpoint(t, db, item.SourceID)
					if !reflect.DeepEqual(*cp, *after) {
						t.Fatalf("invalid child ownership changed parent checkpoint: %s", invalid)
					}
					if err := db.DeleteBatchJob([]string{key}); err != nil {
						t.Fatal(err)
					}
				})
			}
			if err := db.PutLLMCache(childRef.RequestKey, childRaw); err != nil {
				t.Fatal(err)
			}
			if err := db.PutBatchJob([]string{childRef.RequestKey}, childRef.Reference); err != nil {
				t.Fatal(err)
			}
			// Ownership exclusions need only the genuine parent/child. Add the
			// large held queue once for the positive cold-restart delivery path.
			heldQueue := seedPaidResumeEditorialHolds(t, path, newPipeline())
			if err := db.CommitIngestion("", time.Time{}, heldQueue); err != nil {
				t.Fatal(err)
			}
			rotated := groundingQueueItems(t, db, 1)
			if len(rotated) != 1 || rotated[0].SourceID != item.SourceID {
				t.Fatal("fixture target must rotate behind the newly queued holds")
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db, err = storage.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			cold := newPipeline()
			first := groundingQueueItems(t, db, 200)
			for _, selected := range first {
				if selected.SourceID == item.SourceID {
					t.Fatal("fixture target must start behind held rotation")
				}
			}
			if err := cold.Process(context.Background(), first); err != nil {
				t.Fatal(err)
			}
			after, afterState, _ := pendingCheckpoint(t, db, item.SourceID)
			if after.Payload != cp.Payload || after.InputKey != cp.InputKey || afterState.GroundingDeferredReservation != state.GroundingDeferredReservation || afterState.GroundingAttemptCount != 1 {
				t.Fatal("child scheduling changed parent payload/input/reservation")
			}
			if delay := time.Until(after.RetryAt); delay > 0 {
				time.Sleep(delay + time.Millisecond)
			}
			next := groundingQueueItems(t, db, 200)
			found := false
			for _, selected := range next {
				found = found || selected.SourceID == item.SourceID
			}
			if !found {
				t.Error("live exact-scope paid evidence child missed next normal delivery behind 4000 held checkpoints")
			}
			retainedRefs, err := db.ListBatchJobReferences()
			if err != nil || !reflect.DeepEqual(refs, retainedRefs) {
				t.Fatal("scheduling changed retained paid child association")
			}
			retainedRaw, _, err := db.GetLLMCache(childRef.RequestKey)
			if err != nil || retainedRaw != childRaw {
				t.Fatal("scheduling changed exact retained child request")
			}
			if seen, err := db.HasSeen(item.SourceID); err != nil || seen {
				t.Fatal("pending evidence child authorized publication")
			}
			summary, err := db.ProcessingSummary(time.Now().Add(-time.Hour))
			if err != nil || summary.GroundingUnavailable != 0 {
				t.Fatalf("pending child charged an unavailable attempt: %+v %v", summary, err)
			}
			provider.mu.Lock()
			afterParents, afterChildren := provider.initial, provider.evidence
			provider.mu.Unlock()
			if afterParents != parentJobs || afterChildren != childJobs || paidRequests.Load() != beforeRecoveryRequests {
				t.Fatal("recovery dispatched or polled paid work")
			}
			t.Logf("parent=%s parent_jobs=%d child_jobs=%d held=4000 next_delivery=%d picked=%v unchanged_paid_association=true unavailable=0", parentStage, parentJobs, childJobs, len(next), found)
		})
	}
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
// A delivered positive-due candidate can be skipped before processItem (for
// example, by the structured identity guard). Dispatch is not paid progress:
// an unchanged, exactly owned reservation must receive another normal turn.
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
			queued := seedPaidResumeEditorialHolds(t, path, p)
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
			// The scheduler must use a real exact-key retained manifest owner,
			// not merely trust a nonempty checkpoint reservation.
			ownerKey := retainGroundingManifest(t, db, p, state, "retained-provider-reference")
			ownerBefore, ownerExists, ownerErr := db.GetLLMCache(ownerKey)
			if ownerErr != nil || !ownerExists {
				t.Fatalf("retained paid owner missing: %v", ownerErr)
			}
			if legacy {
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
			// Reproduce a dropped admission without consuming or changing the
			// candidate, request or reservation. A provider result becomes ready
			// afterward, while the pipeline is otherwise processing ordinary holds.
			dropped := groundingQueueItems(t, db, 200)
			droppedTarget := false
			for _, item := range dropped {
				droppedTarget = droppedTarget || item.SourceID == target.SourceID
			}
			if !droppedTarget {
				t.Fatal("fixture did not deliver the active paid candidate before the pre-consumption drop")
			}
			afterDrop, _, _ := pendingCheckpoint(t, db, target.SourceID)
			if !reflect.DeepEqual(afterDrop, cp) || len(requests) != 1 {
				t.Fatal("discarded delivery consumed paid work or changed its checkpoint")
			}
			complete = true
			if err := p.Process(ctx, groundingQueueItems(t, db, 200)); err != nil {
				t.Fatal(err)
			}
			rearmed, _, _ := pendingCheckpoint(t, db, target.SourceID)
			if rearmed.Payload != cp.Payload || rearmed.InputKey != cp.InputKey || !rearmed.RetryAt.After(cp.RetryAt) || len(requests) != 1 {
				t.Errorf("normal Process did not rearm the unchanged paid checkpoint after dropped admission: old=%s next=%s calls=%d", cp.RetryAt, rearmed.RetryAt, len(requests))
			}
			if delay := time.Until(rearmed.RetryAt); delay > 0 {
				if delay > time.Second {
					t.Fatalf("rearmed paid work received a penalty backoff: %s", delay)
				}
				time.Sleep(delay + time.Millisecond)
			}
			if ownerAfter, ok, err := db.GetLLMCache(ownerKey); err != nil || !ok || ownerAfter != ownerBefore {
				t.Fatal("normal scheduling changed the retained exact paid request/model/owner")
			}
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
	queued := seedPaidResumeEditorialHolds(t, path, warm)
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

// A valid retained owner does not authorize resetting a future backoff or the
// original due age of work that has not been delivered since it became due.
// This also catches a per-pass repair that blindly retimes every paid owner.
func TestRetainedPaidScheduleDoesNotMoveFutureOrUnconsumedRetries(t *testing.T) {
	for _, kind := range []string{"unconsumed", "future", "superseded_revision", "future_source_outage"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "preserved-retry.db")
			db, err := storage.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			p := New(Config{DB: db, LLMClient: noopLLM{}, Logger: quietLogger()})
			item := structuredWaveCandidate(t, p, "paid:preserved", "Harbor")
			_, state, _ := pendingCheckpoint(t, db, item.SourceID)
			count, reserved, err := db.ReserveGroundingAttemptWithinLimit(item.SourceID, p.maxGroundingAttempts)
			if err != nil || !reserved {
				t.Fatalf("reservation: %v %v", reserved, err)
			}
			token, err := db.GroundingAttemptToken(item.SourceID, count)
			if err != nil {
				t.Fatal(err)
			}
			state.GroundingAttemptCount, state.GroundingDeferredReservation, state.GroundingDeferredStage = count, token, "grounding"
			state.GroundingDeferredInputDigest = p.groundingInputDigest(state)
			state.GroundingDeferredScopeDigest = state.GroundingDeferredInputDigest
			retry := time.Now().UTC().Add(-time.Hour)
			if kind == "future" {
				retry = time.Now().UTC().Add(time.Hour)
			}
			if kind == "future_source_outage" {
				state.RefreshRetries = map[string]time.Time{p.processingInputKey(item): time.Now().Add(time.Hour)}
				state.RefreshRetryAttempts = map[string]int{p.processingInputKey(item): 2}
			}
			if err := p.saveCandidate(p.processingInputKey(item), state, retry); err != nil {
				t.Fatal(err)
			}
			ownerKey := retainGroundingManifest(t, db, p, state, "retained-provider-reference")
			ownerBefore, _, _ := db.GetLLMCache(ownerKey)
			payload, err := json.Marshal(item)
			if err != nil {
				t.Fatal(err)
			}
			revision := item.ContentRevision()
			if kind == "superseded_revision" {
				revision = "new-source-revision"
			}
			if err := db.CommitIngestion("", time.Time{}, []storage.IngestionCandidate{{SourceID: item.SourceID, Source: item.Source, Revision: revision, Payload: string(payload)}}); err != nil {
				t.Fatal(err)
			}
			raw, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			delivered := time.Now().UTC()
			if kind == "unconsumed" {
				delivered = delivered.Add(-2 * time.Hour)
			}
			if _, err := raw.Exec(`UPDATE ingestion_candidates SET delivered_at=? WHERE source_id=?`, delivered.Format(time.RFC3339Nano), item.SourceID); err != nil {
				t.Fatal(err)
			}
			before, _, _ := pendingCheckpoint(t, db, item.SourceID)
			for pass := 0; pass < 2; pass++ {
				if err := p.Process(context.Background(), nil); err != nil {
					t.Fatal(err)
				}
				after, _, _ := pendingCheckpoint(t, db, item.SourceID)
				if !reflect.DeepEqual(before, after) {
					t.Fatalf("pass %d moved unconsumed/future paid retry: before=%s after=%s", pass, before.RetryAt, after.RetryAt)
				}
				if ownerAfter, ok, err := db.GetLLMCache(ownerKey); err != nil || !ok || ownerAfter != ownerBefore {
					t.Fatal("preservation probe changed retained request/model/owner")
				}
			}
		})
	}
}

// An already admitted exact source revision must consume its due paid result
// before recovery can advance that checkpoint deadline for another queue turn.
func TestReviewAlreadySelectedPaidOwnerConsumesWithoutFutureRetiming(t *testing.T) {
	for i := 0; i < 20; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			complete, calls := false, 0
			client := referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error {
				calls++
				if !complete {
					return &llm.PendingBatchError{Keys: []string{"paid"}}
				}
				return nil
			}}
			p := New(Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 1, RetryBackoff: time.Hour})
			item := structuredWaveCandidate(t, p, "review:selected-paid", "Harbor")
			payload, _ := json.Marshal(item)
			if err := db.CommitIngestion("", time.Time{}, []storage.IngestionCandidate{{SourceID: item.SourceID, Source: item.Source, Revision: item.ContentRevision(), Payload: string(payload)}}); err != nil {
				t.Fatal(err)
			}
			ctx, _ := llm.WithStructuredBatch(context.Background())
			if err := p.Process(ctx, []scraper.RawItem{item}); err != nil {
				t.Fatal(err)
			}
			cp, state, _ := pendingCheckpoint(t, db, item.SourceID)
			retainGroundingManifest(t, db, p, state, "retained-provider-reference")
			if delay := time.Until(cp.RetryAt); delay > 0 {
				time.Sleep(delay + time.Millisecond)
			}
			complete = true
			selected := groundingQueueItems(t, db, 200)
			if len(selected) != 1 {
				t.Fatalf("selected=%d", len(selected))
			}
			if err := p.Process(ctx, selected); err != nil {
				t.Fatal(err)
			}
			seen, err := db.HasSeen(item.SourceID)
			if err != nil {
				t.Fatal(err)
			}
			if !seen || calls != 2 {
				t.Fatalf("already selected ready paid result postponed by recovery: seen=%v calls=%d want2", seen, calls)
			}
		})
	}
}
