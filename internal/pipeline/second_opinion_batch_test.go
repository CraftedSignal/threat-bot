package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// A disputed brief is corrected, checked again and, if need be, put to the
// second model. Each of these steps runs at half the price in a batch. Failure
// cases: one runs online all the same; waiting counts as a failed check; a visit
// or a restart while a job runs buys it, or the steps before it, a second time;
// a rule that code removed before the correction makes its answer unusable; the
// verdict of the second model is not the one that counts; after a crash while
// the job starts, the item waits for its turn in the daily rotation.
func TestDisputesAreSettledInBatches(t *testing.T) {
	const first, second = "first-model", "second-model"
	const disputedClaim = "Operators sell the access to other groups."
	report := func(quotes map[string]string) string {
		var issues []any
		for field, quote := range quotes {
			issues = append(issues, map[string]any{"kind": groundingKindUnsupported, "field": field, "brief_quote": quote, "reason": "The source does not say so.", "subject": "", "source_quote": "", "source_evidence_id": ""})
		}
		raw, _ := json.Marshal(map[string]any{"issues": issues})
		return string(raw)
	}
	brief := func(claim string) string {
		return fmt.Sprintf(`id: brief-2026-12-01-harbor
slug: 2026-12-harbor
title: Harbor security notice
summary: Harbor has a documented security configuration issue.
severity: medium
published_at: "2026-12-01T00:00:00Z"
content: Harbor has a documented security configuration issue. %s
affected_products: [Harbor]
references: [https://source.example/second]
action_plan:
  immediate_actions:
    - action: Inventory affected installations and review their security configuration.
      evidence: The source documents a security configuration issue in this product.
rules:
  - title: Harbor Setup Started From a Web Server
    description: Detects the Harbor setup started by a web server process.
    logsource: {category: process_creation, product: windows}
    detection: {selection: {Image|endswith: '\\harbor-setup.exe'}, condition: selection}
    level: medium
`, claim)
	}
	for verdict, accepted := range map[string]bool{"accepts": true, "confirms the dispute": false} {
		t.Run(verdict, func(t *testing.T) {
			service := &batchService{answer: func(model, request string) string {
				switch {
				case model == second && accepted:
					return `{"issues":[]}`
				case writingStage(request) == "correction":
					var corrected revisedBrief
					if err := structuredFromText(brief(disputedClaim), &corrected); err != nil {
						t.Error(err)
					}
					raw, _ := json.Marshal(corrected)
					return string(raw)
				case strings.Contains(request, disputedClaim):
					return report(map[string]string{"content": disputedClaim})
				default:
					return report(map[string]string{"content": keptClaimSentence, "rules[0].title": "Harbor Setup Started From a Web Server"})
				}
			}}
			useBatchService(t, service)
			path := filepath.Join(t.TempDir(), "second-opinion.db")
			db, err := storage.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			online := referenceTestLLM{respond: func(ctx context.Context, _, _ string, _ *llm.Schema, _ any) error {
				t.Errorf("%s ran online", llm.CallMetadataFromContext(ctx).Stage)
				return fmt.Errorf("online")
			}}
			newPipeline := func() *Pipeline {
				return New(Config{DB: db, LLMClient: batchTestClient(t, db, first, online), GroundingReviewLLMClient: batchTestClient(t, db, second, online), Logger: quietLogger(), MaxGroundingAttempts: 1, RetryBackoff: -time.Second})
			}
			p := newPipeline()
			item := scraper.RawItem{SourceID: "second:opinion", Source: "cisa", URL: "https://source.example/second", Title: "Harbor security notice", Content: strings.Repeat("Harbor has a documented security configuration issue. ", 5), Enriched: true}
			if err := p.saveCandidate(p.processingInputKey(item), processingCandidate{Item: item, Extraction: &ExtractionResult{AffectedProducts: []string{"Harbor"}}, BriefYAML: brief(keptClaimSentence), Score: 5, Confidence: 0.9}, time.Time{}); err != nil {
				t.Fatal(err)
			}
			visit := func() {
				t.Helper()
				time.Sleep(2 * time.Millisecond) // a waiting item is due again after one
				if err := p.Process(context.Background(), []scraper.RawItem{item}); err != nil {
					t.Fatal(err)
				}
			}
			var saved *storage.ProcessingCheckpoint // as a crash would leave it
			service.created = func(string) { saved, _ = db.GetProcessingCheckpoint(item.SourceID) }
			check, correction := first+":grounding", first+":correction"
			for _, waiting := range []struct{ running, stage, requests string }{
				{"correction", "grounding", check + " " + correction},
				{second, "grounding_recheck", check + " " + correction + " " + check + " " + second + ":grounding"},
			} {
				service.setRunning(waiting.running, true)
				for i := 0; i < 6 && service.stages() != waiting.requests; i++ {
					visit()
				}
				visit()
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
				if db, err = storage.Open(path); err != nil {
					t.Fatal(err)
				}
				p = newPipeline()
				visit()
				if got := service.stages(); got != waiting.requests {
					t.Fatalf("requests = %q, want %q", got, waiting.requests)
				}
				if _, state, _ := pendingCheckpoint(t, db, item.SourceID); state.GroundingDeferredStage != waiting.stage || state.GroundingAttemptCount != 1 || state.GroundingFailure != nil {
					t.Fatalf("waiting item = stage %q, attempt %d, failure %v", state.GroundingDeferredStage, state.GroundingAttemptCount, state.GroundingFailure)
				}
				if _, quarantined, err := db.PipelineQuarantineReason(item.SourceID); err != nil || quarantined {
					t.Fatalf("waiting ended the item: quarantined=%v err=%v", quarantined, err)
				}
				if err := db.PutProcessingCheckpoint(*saved); err != nil {
					t.Fatal(err)
				}
				if err := p.recoverPendingGroundingSchedule(context.Background(), nil); err != nil {
					t.Fatal(err)
				}
				if cp, err := db.GetProcessingCheckpoint(item.SourceID); err != nil || cp.RetryAt.IsZero() {
					t.Errorf("item without a due time after a crash in %s: %v", waiting.running, err)
				}
				service.setRunning(waiting.running, false)
			}
			visit()
			visit()
			if got, want := service.stages(), check+" "+correction+" "+check+" "+second+":grounding"; got != want {
				t.Errorf("requests = %q, want %q", got, want)
			}
			drafts := 0
			for _, err := range db.DraftsWithStatus(storage.StatusPending) {
				if err != nil {
					t.Fatal(err)
				}
				drafts++
			}
			_, quarantined, err := db.PipelineQuarantineReason(item.SourceID)
			if err != nil || (drafts == 1) != accepted || quarantined == accepted {
				t.Errorf("second opinion %s: %d drafts, quarantined=%v, err=%v", verdict, drafts, quarantined, err)
			}
			if refs, err := db.ListBatchJobReferences(); err != nil || len(refs) != 0 {
				t.Errorf("answers that were used still hold %d jobs, err=%v", len(refs), err)
			}
		})
	}
}
