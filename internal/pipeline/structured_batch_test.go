package pipeline

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

func (p *Pipeline) processStructuredBatchWork(ctx context.Context, work []scraper.RawItem, published *int, flush func(context.Context, func(llm.Request) bool) bool) error {
	w := newStructuredBatchWork(p, published)
	if err := w.process(ctx, work); err != nil {
		return err
	}
	return w.resume(ctx, flush)
}

func structuredWaveCandidate(t *testing.T, p *Pipeline, id, product string, cves ...string) scraper.RawItem {
	t.Helper()
	item := scraper.RawItem{SourceID: id, Source: "cisa", Title: strings.TrimSpace(strings.Join(cves, " ") + " " + product + " security notice"), URL: "https://source.example/" + id,
		Content: strings.Repeat(product+" has a documented security configuration issue. ", 5), Enriched: true}
	state := processingCandidate{Item: item, Score: 5, Confidence: .9, Extraction: &ExtractionResult{CVEs: cves, AffectedProducts: []string{product}}, BriefYAML: fmt.Sprintf(`id: %s
slug: %s
title: %s security notice
summary: %s has a documented security configuration issue.
severity: medium
published_at: "2026-12-01T00:00:00Z"
content: %s has a documented security configuration issue.
affected_products: [%s]
references: [%s]
action_plan:
  immediate_actions:
    - action: Inventory affected installations and review their security configuration.
      evidence: The source documents a security configuration issue in this product.
`, id, id, product, product, product, product, item.URL)}
	if err := p.saveCandidate(p.processingInputKey(item), state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	return item
}

// Every eligible independent candidate reaches its next boundary before one
// grouped flush; resumption still passes through real SQLite/checker/dedup.
func TestStructuredBatchWavesGroupAndResumeIndependentCandidates(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	answered := map[string]bool{}
	var queued []string
	client := referenceTestLLM{respond: func(ctx context.Context, _, _ string, _ *llm.Schema, out any) error {
		id := llm.CallMetadataFromContext(ctx).SourceID
		if _, ok := out.(*groundingReport); !ok {
			t.Fatalf("unexpected model boundary %T", out)
		}
		if !answered[id] {
			queued = append(queued, id)
			return &llm.PendingBatchError{Keys: []string{id}}
		}
		return nil
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	items := []scraper.RawItem{structuredWaveCandidate(t, p, "first", "Harbor"), structuredWaveCandidate(t, p, "second", "Beacon")}
	ctx, _ := llm.WithStructuredBatch(context.Background())
	flushes := 0
	flush := func(ctx context.Context, eligible func(llm.Request) bool) bool {
		if len(queued) == 0 {
			return false
		}
		flushes++
		if len(queued) != 2 {
			t.Fatalf("structured calls were flushed per candidate: %v", queued)
		}
		for _, id := range queued {
			if !eligible(llm.Request{Metadata: llm.CallMetadata{SourceID: id}}) {
				t.Fatalf("current pending candidate ineligible: %s", id)
			}
			answered[id] = true
		}
		queued = nil
		return true
	}
	published := 0
	if err := p.processStructuredBatchWork(ctx, items, &published, flush); err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if seen, err := db.HasSeen(item.SourceID); err != nil || !seen {
			t.Fatalf("candidate did not resume: %s seen=%v err=%v", item.SourceID, seen, err)
		}
	}
	if flushes != 1 || p.Decisions(time.Hour).Drafts != 2 || p.Decisions(time.Hour).Failed != 0 {
		t.Fatalf("waves=%d decisions=%+v", flushes, p.Decisions(time.Hour))
	}
}

func TestStructuredBatchDispatchRejectsChangedCurrentState(t *testing.T) {
	for _, change := range []string{"checkpoint", "seen", "policy", "evidence", "merge_target", "hold", "cancel", "admission"} {
		t.Run(change, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			p := New(Config{DB: db, LLMClient: noopLLM{}, Logger: quietLogger()})
			item := structuredWaveCandidate(t, p, "first", "Harbor")
			if change == "merge_target" {
				if err := db.CreateDraft(&storage.Draft{ID: "target", BriefYAML: "id: target\ncontent: original\n", Status: storage.StatusPending, CreatedAt: time.Now()}); err != nil {
					t.Fatal(err)
				}
				cp, err := db.GetProcessingCheckpoint(item.SourceID)
				if err != nil || cp == nil {
					t.Fatal(err)
				}
				var state processingCandidate
				if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
					t.Fatal(err)
				}
				state.MergeDraftID = "target"
				state.MergeTargetKey, err = p.mergeTargetKey("target")
				if err != nil {
					t.Fatal(err)
				}
				if err := p.saveCandidate(cp.InputKey, state, time.Time{}); err != nil {
					t.Fatal(err)
				}
			}
			cp, err := db.GetProcessingCheckpoint(item.SourceID)
			if err != nil || cp == nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if !p.structuredBatchEligible(ctx, item, *cp) {
				t.Fatal("unchanged candidate rejected")
			}
			switch change {
			case "checkpoint":
				changed := *cp
				changed.Payload += "\n# changed by another writer\n"
				err = db.PutProcessingCheckpoint(changed)
			case "seen":
				err = p.markSeen(item)
			case "policy":
				p.processingPolicy = "changed-model"
			case "evidence":
				item.Content += " material new evidence"
			case "merge_target":
				err = db.UpdateDraftYAML("target", "id: target\ncontent: changed\n")
			case "hold":
				state := processingCandidate{Item: item, ReviewHold: true}
				err = p.saveCandidate(p.processingInputKey(item), state, time.Time{})
			case "cancel":
				cancel()
			case "admission":
				p.admission = paidadmission.New()
				p.admission.Hold()
			}
			if err != nil {
				t.Fatal(err)
			}
			if p.structuredBatchEligible(ctx, item, *cp) {
				t.Fatalf("stale unsent work still eligible after %s", change)
			}
		})
	}
}

func TestStructuredBatchPendingJobDoesNotRepeatWaitWithinChunk(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	checks := 0
	client := referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error {
		checks++
		return &llm.PendingBatchError{Keys: []string{"existing-paid-job"}}
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	item := structuredWaveCandidate(t, p, "first", "Harbor")
	ctx, _ := llm.WithStructuredBatch(context.Background())
	flushes, published := 0, 0
	err := p.processStructuredBatchWork(ctx, []scraper.RawItem{item}, &published, func(context.Context, func(llm.Request) bool) bool {
		flushes++
		return false // Provider is still pending; nothing new to consume.
	})
	if err != nil || checks != 1 || flushes != 1 {
		t.Fatalf("pending job was waited repeatedly: checks=%d flushes=%d err=%v", checks, flushes, err)
	}
	if seen, err := db.HasSeen(item.SourceID); err != nil || seen {
		t.Fatalf("pending candidate consumed: seen=%v err=%v", seen, err)
	}
}

func TestStructuredBatchKeepsEarlierOverlappingCandidateFirst(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	var queued []string
	client := referenceTestLLM{respond: func(ctx context.Context, _ string, _ string, _ *llm.Schema, _ any) error {
		queued = append(queued, llm.CallMetadataFromContext(ctx).SourceID)
		return &llm.PendingBatchError{Keys: []string{"reserved-check"}}
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	items := []scraper.RawItem{structuredWaveCandidate(t, p, "first", "Harbor"), structuredWaveCandidate(t, p, "later", "Harbor")}
	ctx, _ := llm.WithStructuredBatch(context.Background())
	published := 0
	err := p.processStructuredBatchWork(ctx, items, &published, func(context.Context, func(llm.Request) bool) bool {
		if len(queued) != 1 || queued[0] != "first" {
			t.Fatalf("later overlapping source overtook pending predecessor: %v", queued)
		}
		return false
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if seen, err := db.HasSeen(item.SourceID); err != nil || seen {
			t.Fatalf("pending predecessor or successor consumed: %s %v", item.SourceID, err)
		}
	}
}

// Reports about different CVEs of one product never join, so none of them has to
// wait for another: a browser or kernel release brings dozens, and when they
// took turns the last ones waited for more than a week. A report that names no
// CVE may turn out to be about any of them.
func TestStructuredBatchProductHoldsBackOnlyReportsThatCouldJoin(t *testing.T) {
	for _, test := range []struct {
		name         string
		first, later []string
		want         []string
	}{
		{"different CVEs", []string{"CVE-2026-5001"}, []string{"CVE-2026-5002"}, []string{"first", "later"}},
		{"later names none", []string{"CVE-2026-5001"}, nil, []string{"first"}},
		{"first names none", nil, []string{"CVE-2026-5002"}, []string{"first"}},
		{"one CVE in common", []string{"CVE-2026-5001", "CVE-2026-5002"}, []string{"CVE-2026-5002"}, []string{"first"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			var queued []string
			client := referenceTestLLM{respond: func(ctx context.Context, _ string, _ string, _ *llm.Schema, _ any) error {
				queued = append(queued, llm.CallMetadataFromContext(ctx).SourceID)
				return &llm.PendingBatchError{Keys: []string{"reserved-check"}}
			}}
			p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
			items := []scraper.RawItem{structuredWaveCandidate(t, p, "first", "Harbor", test.first...), structuredWaveCandidate(t, p, "later", "Harbor", test.later...)}
			ctx, _ := llm.WithStructuredBatch(context.Background())
			published := 0
			if err := p.processStructuredBatchWork(ctx, items, &published, func(context.Context, func(llm.Request) bool) bool { return false }); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(queued, test.want) {
				t.Fatalf("sent to the model: %v, want %v", queued, test.want)
			}
		})
	}
}

// The queue serves a due retry once. An item that only waited behind another one
// has not used its turn: without a new due time it would wait until the whole
// queue has been round.
func TestDueRetryPutBackBehindAnotherItemStaysDue(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	client := referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error {
		return &llm.PendingBatchError{Keys: []string{"reserved-check"}}
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	items := []scraper.RawItem{structuredWaveCandidate(t, p, "first", "Harbor"), structuredWaveCandidate(t, p, "later", "Harbor")}
	saved, err := db.GetProcessingCheckpoint("later")
	if err != nil {
		t.Fatal(err)
	}
	due := *saved
	due.RetryAt = time.Now().Add(-time.Hour)
	if ok, err := db.ReplaceProcessingCheckpointIfUnchanged(*saved, due); err != nil || !ok {
		t.Fatalf("saving the due retry: %v %v", ok, err)
	}
	waiting := slices.Clone(items)
	for i := range 8 {
		waiting = append(waiting, scraper.RawItem{SourceID: fmt.Sprintf("other-%d", i), Source: "cisa", Title: "Other notice", Content: "Waiting for its turn."})
	}
	if err := p.retainBatchItems(waiting); err != nil {
		t.Fatal(err)
	}
	served := func() []string {
		t.Helper()
		time.Sleep(2 * time.Millisecond) // Due times have millisecond precision.
		candidates, err := db.NextIngestionCandidates(4)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, c := range candidates {
			ids = append(ids, c.SourceID)
		}
		return ids
	}
	if ids := served(); !slices.Contains(ids, "first") || !slices.Contains(ids, "later") {
		t.Fatalf("first delivery: %v", ids)
	}
	published := 0
	if err := p.processBatchChunk(context.Background(), items, &published); err != nil {
		t.Fatal(err)
	}
	if ids := served(); !slices.Contains(ids, "later") {
		t.Fatalf("the item lost its turn; next delivery: %v", ids)
	}
}

func TestStructuredBatchFlushRejectsChangedVerifiedPrimaryEvidence(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	client := referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error {
		return &llm.PendingBatchError{Keys: []string{"reserved-check"}}
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	p.cveVerifier = completenessVerifier(t)
	p.cveEnricher = NewCVEEnricher(p.cveVerifier)
	item := structuredWaveCandidate(t, p, "first", "Example Harbor")
	item.Title += " CVE-2099-4001"
	item.Content = syntheticCompletenessSource
	state := processingCandidate{Item: item, Extraction: &ExtractionResult{CVEs: []string{"CVE-2099-4001"}}, BriefYAML: syntheticCompletenessBrief(t, true), Score: 5, Confidence: 1}
	if err := p.saveCandidate(p.processingInputKey(item), state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	ctx, _ := llm.WithStructuredBatch(context.Background())
	published := 0
	flushes := 0
	err := p.processStructuredBatchWork(ctx, []scraper.RawItem{item}, &published, func(ctx context.Context, eligible func(llm.Request) bool) bool {
		flushes++
		cp, err := db.GetProcessingCheckpoint(item.SourceID)
		if err != nil || cp == nil {
			t.Fatal(err)
		}
		var saved processingCandidate
		if err := yaml.Unmarshal([]byte(cp.Payload), &saved); err != nil {
			t.Fatal(err)
		}
		req := llm.Request{Metadata: llm.CallMetadata{SourceID: item.SourceID, Stage: "grounding"}, Scope: "grounding:reserved:" + saved.GroundingDeferredScopeDigest + "/initial"}
		if !eligible(req) {
			t.Fatal("original verified evidence rejected")
		}
		meta := p.cveVerifier.cache["CVE-2099-4001"]
		meta.CNAFacts = append(meta.CNAFacts, cnaSourceFact{CVEID: "CVE-2099-4001", Product: "Example Harbor", Kind: "solution", Text: "Example Harbor now requires the vendor security hotfix."})
		if eligible(req) {
			t.Fatal("unsent check retained stale primary evidence after source refresh")
		}
		return false
	})
	if err != nil || flushes != 1 {
		t.Fatalf("flush=%d err=%v", flushes, err)
	}
}
