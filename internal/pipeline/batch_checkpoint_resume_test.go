package pipeline

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

func pendingCheckpoint(t *testing.T, db *storage.DB, id string) (*storage.ProcessingCheckpoint, processingCandidate, map[string]any) {
	t.Helper()
	cp, err := db.GetProcessingCheckpoint(id)
	if err != nil || cp == nil {
		t.Fatalf("pending paid work lost its checkpoint: %v", err)
	}
	var state processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := yaml.Unmarshal([]byte(cp.Payload), &payload); err != nil {
		t.Fatal(err)
	}
	return cp, state, payload
}

// A queued call is the same reserved round after a process/database restart.
// A pending recheck resumes its own result handling without another repair.
func TestPendingGroundingBatchReusesRoundAndRecheckStageAcrossRestart(t *testing.T) {
	for _, stage := range []string{"initial", "recheck"} {
		t.Run(stage, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "grounding.db")
			db, err := storage.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			pending := true
			var stages []string
			var reservedToken string
			client := referenceTestLLM{respond: func(ctx context.Context, _, system string, _ *llm.Schema, out any) error {
				callStage := llm.CallMetadataFromContext(ctx).Stage
				stages = append(stages, callStage)
				if system == groundingRepairSystemPrompt {
					return structuredFromText(keptClaimBrief("Review Windows process creation telemetry."), out)
				}
				if !pending {
					_, saved, _ := pendingCheckpoint(t, db, "batch:"+stage)
					if saved.GroundingDeferredReservation != reservedToken || saved.GroundingDeferredStage != callStage {
						t.Fatalf("resumed completed artifact lost durable round before consumption: token=%q want=%q stage=%q want=%q", saved.GroundingDeferredReservation, reservedToken, saved.GroundingDeferredStage, callStage)
					}
				}
				report := out.(*groundingReport)
				if stage == "recheck" && callStage == "grounding" {
					*report = groundingReport{Issues: []groundingIssue{{Kind: groundingKindUnsupported, Field: "content", BriefQuote: keptClaimSentence, Reason: "The source reports no exploit chain or privilege escalation."}}}
					return nil
				}
				if pending {
					return &llm.PendingBatchError{Keys: []string{"reserved-report"}}
				}
				if stage == "recheck" {
					report.Issues = []groundingIssue{{Kind: groundingKindUnsupported, Field: "content", BriefQuote: "Review Windows process creation telemetry.", Reason: "The revised claim is still unsupported."}}
				}
				return nil
			}}
			cfg := Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 1, RetryBackoff: time.Hour}
			item := scraper.RawItem{SourceID: "batch:" + stage, Source: "research", URL: "https://vendor.example/windows", Title: "Windows path detection", Content: strings.Repeat("Windows process creation telemetry shows cmd.exe. ", 10), Enriched: true}
			brief := keptClaimBrief("Review Windows process creation telemetry.")
			if stage == "recheck" {
				brief = keptClaimBrief("Review Windows process creation telemetry. " + keptClaimSentence)
			}
			p := New(cfg)
			ctx, _ := llm.WithStructuredBatch(context.Background())
			err = p.processCandidate(ctx, p.processingInputKey(item), processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1})
			var wait *llm.PendingBatchError
			if !errors.As(err, &wait) {
				t.Fatalf("queued %s was treated as failed paid work: %v", stage, err)
			}
			cp, state, _ := pendingCheckpoint(t, db, item.SourceID)
			token := state.GroundingDeferredReservation
			reservedToken = token
			if !cp.RetryAt.IsZero() || token == "" || state.GroundingAttemptCount != 1 {
				t.Fatalf("queued %s lost dispatch eligibility/reserved round: retry=%v token=%q count=%d", stage, cp.RetryAt, token, state.GroundingAttemptCount)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db, err = storage.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			cfg.DB = db
			pending = false
			ctx, _ = llm.WithStructuredBatch(context.Background())
			if err := New(cfg).processItem(ctx, item); err != nil {
				t.Fatal(err)
			}
			want := "grounding,grounding"
			if stage == "recheck" {
				want = "grounding,grounding_repair,grounding_recheck,grounding_recheck"
			}
			if got := strings.Join(stages, ","); got != want {
				t.Fatalf("resumed %s bought another stage: got=%s want=%s", stage, got, want)
			}
			if stage == "recheck" {
				if reason, ok, err := db.PipelineQuarantineReason(item.SourceID); err != nil || !ok || !strings.Contains(reason, "revised claim") {
					t.Fatalf("resumed failed recheck did not follow existing budget handling: %v %q %v", ok, reason, err)
				}
			} else if seen, err := db.HasSeen(item.SourceID); err != nil || !seen {
				t.Fatalf("accepted pending check never completed: %v %v", seen, err)
			}
			summary, err := db.ProcessingSummary(time.Now().Add(-time.Hour))
			if err != nil || summary.GroundingUnavailable != 0 {
				t.Fatalf("queued work recorded provider outage: %+v %v", summary, err)
			}
		})
	}
}

type queuedClaimLLM struct {
	acceptedClaimLLM
	pending  bool
	failures int
	attempts []int
	t        *testing.T
	db       *storage.DB
}

func (c *queuedClaimLLM) GenerateStructured(ctx context.Context, prompt, system string, schema *llm.Schema, out any) error {
	if system == groundingClaimsSystem {
		_, state, _ := pendingCheckpoint(c.t, c.db, claimRetryItem().SourceID)
		c.attempts = append(c.attempts, state.ClaimAssessment.Attempts)
		if c.failures > 0 {
			c.failures--
			return errors.New("provider temporarily unavailable")
		}
		if c.pending {
			return &llm.PendingBatchError{Keys: []string{"reserved-claim"}}
		}
	}
	return c.acceptedClaimLLM.GenerateStructured(ctx, prompt, system, schema, out)
}
func TestPendingDiscoveryClaimBatchReusesAssessmentAttemptAcrossRestart(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	client := &queuedClaimLLM{acceptedClaimLLM: acceptedClaimLLM{claimRetryLLM: claimRetryLLM{grounded: true}}, pending: true, failures: 2, t: t, db: db}
	cfg := Config{DB: db, LLMClient: client, Logger: quietLogger(), QualityThreshold: 1, MaxGroundingAttempts: 3}
	for range 2 {
		ctx, _ := llm.WithStructuredBatch(context.Background())
		if err := New(cfg).processItem(ctx, claimRetryItem()); err == nil || !strings.Contains(err.Error(), "provider temporarily unavailable") {
			t.Fatalf("fixture did not reserve previous claim attempts: %v", err)
		}
		expireClaimRetry(t, db, claimRetryItem().SourceID)
	}
	ctx, _ := llm.WithStructuredBatch(context.Background())
	err := New(cfg).processItem(ctx, claimRetryItem())
	var wait *llm.PendingBatchError
	if !errors.As(err, &wait) {
		t.Fatalf("queued claim did not suspend: %v", err)
	}
	cp, state, _ := pendingCheckpoint(t, db, claimRetryItem().SourceID)
	if !cp.RetryAt.IsZero() || state.ClaimAssessment.Outcome != "pending" || state.ClaimAssessment.Attempts != 3 {
		t.Fatalf("queued claim became a failed assessment: retry=%v assessment=%+v", cp.RetryAt, state.ClaimAssessment)
	}
	client.pending = false
	ctx, _ = llm.WithStructuredBatch(context.Background())
	_ = New(cfg).processItem(ctx, claimRetryItem())
	if len(client.attempts) != 4 || client.attempts[0] != 1 || client.attempts[1] != 2 || client.attempts[2] != 3 || client.attempts[3] != 3 || client.assemblies != 1 {
		t.Fatalf("queued claim repurchased a new assessment: attempts=%v assembly=%d", client.attempts, client.assemblies)
	}
}

func TestPendingRuleRepairKeepsDurableIdentityBeforeGroundingRound(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	var tokens, attempts []string
	client := referenceTestLLM{respond: func(ctx context.Context, _, system string, _ *llm.Schema, _ any) error {
		if system != ruleRepairSystemPrompt {
			t.Fatalf("unexpected queued rule boundary: %s", llm.CallMetadataFromContext(ctx).Stage)
		}
		cp, state, payload := pendingCheckpoint(t, db, "batch:rule")
		if !cp.RetryAt.IsZero() || state.BriefYAML != repairBrief || state.GroundingAttemptCount != 0 {
			t.Fatal("queued rule mutated candidate or reserved a grounding round")
		}
		token, _ := payload["rulerepairreservation"].(string)
		tokens = append(tokens, token)
		attempts = append(attempts, llm.CallMetadataFromContext(ctx).AttemptID)
		return &llm.PendingBatchError{Keys: []string{"reserved-rule"}}
	}}
	cfg := Config{DB: db, LLMClient: client, Logger: quietLogger()}
	p := New(cfg)
	item := scraper.RawItem{SourceID: "batch:rule", Source: "research", URL: "https://vendor.example/windows", Title: "Windows rule", Content: strings.Repeat("Windows process creation telemetry. ", 10), Enriched: true}
	if err := p.saveCandidate(p.processingInputKey(item), processingCandidate{Item: item, BriefYAML: repairBrief, Score: 5, Confidence: 1}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		time.Sleep(2 * time.Millisecond) // a waiting item is due again after one
		ctx, _ := llm.WithStructuredBatch(context.Background())
		var wait *llm.PendingBatchError
		if err := New(cfg).processItem(ctx, item); !errors.As(err, &wait) {
			t.Fatalf("rule repair did not suspend: %v", err)
		}
	}
	if len(tokens) != 2 || tokens[0] == "" || tokens[0] != tokens[1] || attempts[0] == attempts[1] {
		t.Fatalf("rule slot changed with process attempt: tokens=%v attempts=%v", tokens, attempts)
	}
}

// Keeping a cached-result reservation through consumption must not reuse it
// forever after a definite provider/online-repair failure consumes the round.
func TestResumedGroundingDefiniteFailureConsumesReservedRound(t *testing.T) {
	for _, boundary := range []string{"check", "repair", "recheck"} {
		t.Run(boundary, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			pending := true
			client := referenceTestLLM{respond: func(ctx context.Context, _, system string, _ *llm.Schema, out any) error {
				callStage := llm.CallMetadataFromContext(ctx).Stage
				fails := boundary == "check" && callStage == "grounding" || boundary == "repair" && system == groundingRepairSystemPrompt || boundary == "recheck" && callStage == "grounding_recheck"
				if fails {
					if pending {
						return &llm.PendingBatchError{Keys: []string{"reserved-failure"}}
					}
					return errors.New("definite provider failure")
				}
				if system == groundingRepairSystemPrompt {
					return structuredFromText(keptClaimBrief("Review Windows process creation telemetry."), out)
				}
				out.(*groundingReport).Issues = []groundingIssue{{Kind: groundingKindUnsupported, Field: "content", BriefQuote: keptClaimSentence, Reason: "The source reports no exploit chain or privilege escalation."}}
				return nil
			}}
			cfg := Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 2, RetryBackoff: time.Minute}
			item := scraper.RawItem{SourceID: "batch:failure:" + boundary, Source: "research", URL: "https://vendor.example/windows", Title: "Windows path detection", Content: strings.Repeat("Windows process creation telemetry shows cmd.exe. ", 10), Enriched: true}
			p := New(cfg)
			ctx, _ := llm.WithStructuredBatch(context.Background())
			var wait *llm.PendingBatchError
			err := p.processCandidate(ctx, p.processingInputKey(item), processingCandidate{Item: item, BriefYAML: keptClaimBrief("Review Windows process creation telemetry. " + keptClaimSentence), Score: 5, Confidence: 1})
			if !errors.As(err, &wait) {
				t.Fatalf("fixture did not queue at %s: %v", boundary, err)
			}
			_, state, _ := pendingCheckpoint(t, db, item.SourceID)
			if state.GroundingDeferredReservation == "" {
				t.Fatal("fixture did not reserve pending round")
			}
			pending = false
			ctx, _ = llm.WithStructuredBatch(context.Background())
			if err := New(cfg).processItem(ctx, item); err == nil || !strings.Contains(err.Error(), "definite provider failure") {
				t.Fatalf("definite failure not returned: %v", err)
			}
			cp, state, _ := pendingCheckpoint(t, db, item.SourceID)
			if state.GroundingDeferredReservation != "" || state.GroundingDeferredStage != "" || !cp.RetryAt.After(time.Now()) || state.GroundingAttemptCount != 1 {
				t.Fatalf("definite failure kept reserved round: token=%q stage=%q attempts=%d retry=%v", state.GroundingDeferredReservation, state.GroundingDeferredStage, state.GroundingAttemptCount, cp.RetryAt)
			}
			expireClaimRetry(t, db, item.SourceID)
			ctx, _ = llm.WithStructuredBatch(context.Background())
			_ = New(cfg).processItem(ctx, item)
			if reason, ok, err := db.PipelineQuarantineReason(item.SourceID); err != nil || !ok || !strings.Contains(reason, "grounding unavailable within retry budget") {
				t.Fatalf("definite %s failure reused same round beyond budget: held=%v reason=%q err=%v", boundary, ok, reason, err)
			}
		})
	}
}

// Cancellation can leave a paid batch request running. Its old association
// must keep the exact prefix instead of granting a new round on the next poll.
func TestResumedGroundingCancellationRetainsReservedRound(t *testing.T) {
	for _, boundary := range []string{"check", "repair", "recheck"} {
		t.Run(boundary, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			pending := true
			var cancel context.CancelFunc
			client := referenceTestLLM{respond: func(ctx context.Context, _, system string, _ *llm.Schema, out any) error {
				callStage := llm.CallMetadataFromContext(ctx).Stage
				pauses := boundary == "check" && callStage == "grounding" || boundary == "repair" && system == groundingRepairSystemPrompt || boundary == "recheck" && callStage == "grounding_recheck"
				if pauses {
					if pending {
						return &llm.PendingBatchError{Keys: []string{"reserved-cancelled"}}
					}
					cancel()
					return context.Canceled
				}
				if system == groundingRepairSystemPrompt {
					return structuredFromText(keptClaimBrief("Review Windows process creation telemetry."), out)
				}
				out.(*groundingReport).Issues = []groundingIssue{{Kind: groundingKindUnsupported, Field: "content", BriefQuote: keptClaimSentence, Reason: "The source reports no exploit chain or privilege escalation."}}
				return nil
			}}
			cfg := Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 2, RetryBackoff: time.Minute}
			item := scraper.RawItem{SourceID: "batch:cancelled:" + boundary, Source: "research", URL: "https://vendor.example/windows", Title: "Windows path detection", Content: strings.Repeat("Windows process creation telemetry shows cmd.exe. ", 10), Enriched: true}
			p := New(cfg)
			ctx, _ := llm.WithStructuredBatch(context.Background())
			var wait *llm.PendingBatchError
			err := p.processCandidate(ctx, p.processingInputKey(item), processingCandidate{Item: item, BriefYAML: keptClaimBrief("Review Windows process creation telemetry. " + keptClaimSentence), Score: 5, Confidence: 1})
			if !errors.As(err, &wait) {
				t.Fatalf("fixture did not queue at %s: %v", boundary, err)
			}
			_, before, _ := pendingCheckpoint(t, db, item.SourceID)
			if before.GroundingDeferredReservation == "" {
				t.Fatal("fixture did not reserve pending round")
			}
			pending = false
			ctx, cancel = context.WithCancel(context.Background())
			defer cancel()
			ctx, _ = llm.WithStructuredBatch(ctx)
			if err := New(cfg).processItem(ctx, item); !errors.Is(err, context.Canceled) {
				t.Fatalf("lost resumed cancellation: %v", err)
			}
			_, after, _ := pendingCheckpoint(t, db, item.SourceID)
			if after.GroundingDeferredReservation != before.GroundingDeferredReservation || after.GroundingDeferredStage != before.GroundingDeferredStage || after.GroundingAttemptCount != 1 {
				t.Fatalf("cancelled %s changed paid round identity: before=%q/%q after=%q/%q count=%d", boundary, before.GroundingDeferredReservation, before.GroundingDeferredStage, after.GroundingDeferredReservation, after.GroundingDeferredStage, after.GroundingAttemptCount)
			}
			summary, err := db.ProcessingSummary(time.Now().Add(-time.Hour))
			if err != nil || summary.GroundingUnavailable != 0 {
				t.Fatalf("cancelled pending work recorded outage: %+v %v", summary, err)
			}
		})
	}
}
