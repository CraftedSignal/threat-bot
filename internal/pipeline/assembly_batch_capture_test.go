package pipeline

import (
	"context"
	"errors"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

func TestAssemblyBatchCaptureMatchesOnlineRequestWithoutInference(t *testing.T) {
	item := scraper.RawItem{SourceID: "source:1", Source: "nvd", Title: "CVE-2099-1001 advisory", Content: "CVE-2099-1001 affects Example Product."}
	ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{SourceID: item.SourceID, Stage: "assembly", AttemptID: "attempt"})
	online := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	if _, err := NewBriefAssembler(online).Assemble(ctx, item, nil, nil); err != nil {
		t.Fatal(err)
	}
	candidate := &briefScriptedLLM{}
	var captured llm.Request
	capture := assemblyBatchCapture(func(_ scraper.RawItem, _ *ExtractionResult, req llm.Request) error { captured = req; return nil })
	captureCtx := context.WithValue(ctx, assemblyBatchCaptureKey{}, capture)
	_, err := NewBriefAssembler(candidate).Assemble(captureCtx, item, nil, nil)
	if !errors.Is(err, errAssemblyBatchDeferred) || len(candidate.prompts) != 0 {
		t.Fatalf("capture made inference or failed to defer: calls=%d err=%v", len(candidate.prompts), err)
	}
	if captured.Prompt != online.prompts[0] || captured.System != online.systems[0] || captured.Schema != briefResponseSchema || !captured.JSON || !captured.Structured || captured.Metadata.SourceID != item.SourceID || captured.Metadata.Stage != "assembly" {
		t.Fatalf("capture differs from online assembly request: %+v", captured.Metadata)
	}
}

func TestAssemblyBatchCaptureKeepsPriorPaidCacheHits(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := scraper.RawItem{SourceID: "source:1", Source: "bsi", Title: "Vendor advisory", Content: "CVE-2099-1001 affects Example Product."}
	ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{SourceID: item.SourceID, Stage: "assembly"})
	probe := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	if _, err := NewBriefAssembler(probe).Assemble(ctx, item, nil, nil); err != nil {
		t.Fatal(err)
	}
	live := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	cached := llm.NewCachedClient(live, "m", db, quietLogger())
	var seed generatedBrief
	if err := cached.GenerateStructured(ctx, probe.prompts[0], briefSystemPrompt, briefResponseSchema, &seed); err != nil {
		t.Fatal(err)
	}
	captures := 0
	capture := assemblyBatchCapture(func(_ scraper.RawItem, _ *ExtractionResult, _ llm.Request) error { captures++; return nil })
	if _, err := NewBriefAssembler(cached).Assemble(context.WithValue(ctx, assemblyBatchCaptureKey{}, capture), item, nil, nil); err != nil || captures != 0 || len(live.prompts) != 1 {
		t.Fatalf("old cached assembly not reused: captures=%d calls=%d err=%v", captures, len(live.prompts), err)
	}
}

type assemblyTestKeyer struct{}

func (assemblyTestKeyer) StructuredAssemblyKey(req llm.Request, _ llm.CacheStore) (string, error) {
	return "model:" + req.Prompt, nil
}

func TestAssemblyBatchCollectorFencesSourceAndOrdersConflicts(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	p := New(Config{DB: db, LLMClient: &briefScriptedLLM{}, Logger: quietLogger()})
	collector := newAssemblyBatchCollector(p, assemblyTestKeyer{})
	first := scraper.RawItem{SourceID: "first", Source: "vendor", Title: "CVE-2099-1001 advisory", Content: "CVE-2099-1001 affects a product."}
	second := scraper.RawItem{SourceID: "second", Source: "vendor", Title: "Other report", Content: "CVE-2099-1001 affects another product.", BodyCVEsAreSubjects: true}
	schema := llm.MustSchemaOf[generatedBrief]()
	req := llm.Request{Prompt: "first evidence", System: "s", JSON: true, Structured: true, Schema: schema, Metadata: llm.CallMetadata{SourceID: "first", Stage: "assembly"}}
	if err := collector.capture(first, nil, req); err != nil {
		t.Fatal(err)
	}
	next := req
	next.Prompt = "second evidence"
	next.Metadata.SourceID = "second"
	if err := collector.capture(second, nil, next); !errors.Is(err, errAssemblyBatchDeferred) {
		t.Fatalf("overlapping advisory not deferred: %v", err)
	}
	if work, err := db.GetSourceBatchWork("second", "assembly"); err != nil || work != nil {
		t.Fatalf("conflicting request was reserved: %+v %v", work, err)
	}
	changed := first
	changed.Content = "Changed evidence about CVE-2099-1002."
	replacement := req
	replacement.Prompt = "changed evidence"
	fresh := newAssemblyBatchCollector(p, assemblyTestKeyer{})
	if err := fresh.capture(changed, nil, replacement); err != nil {
		t.Fatal(err)
	}
	if len(fresh.requests) != 1 || fresh.requests[0].Prompt != req.Prompt {
		t.Fatalf("changed source displaced unresolved work: %+v", fresh.requests)
	}
	stored, err := db.GetSourceBatchWork("first", "assembly")
	if err != nil || stored == nil || stored.RequestKey != "model:first evidence" {
		t.Fatalf("earlier source fence lost: %+v %v", stored, err)
	}
}

type assemblyBatchTestPrefetch struct{ db *storage.DB }

func (f *assemblyBatchTestPrefetch) Prefetch(_ context.Context, reqs []llm.Request) {
	for _, req := range reqs {
		if req.Prompt == "ready" {
			_ = f.db.PutLLMCache("model:"+req.Prompt, scopeGuidanceTestBrief)
		}
	}
}
func (f *assemblyBatchTestPrefetch) Cached(req llm.Request, out any) bool {
	raw, ok, err := f.db.GetLLMCache("model:" + req.Prompt)
	return err == nil && ok && llm.DecodeStructured(raw, out) == nil
}

func TestAssemblyBatchCollectorOnlyReleasesSettledSourceWork(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	p := New(Config{DB: db, LLMClient: &briefScriptedLLM{}, Logger: quietLogger()})
	c := newAssemblyBatchCollector(p, assemblyTestKeyer{})
	schema := llm.MustSchemaOf[generatedBrief]()
	for _, id := range []string{"ready", "pending"} {
		item := scraper.RawItem{SourceID: id, Source: "vendor", Title: id, Content: "independent " + id}
		req := llm.Request{Prompt: id, JSON: true, Structured: true, Schema: schema, Metadata: llm.CallMetadata{SourceID: id, Stage: "assembly"}}
		if err := c.capture(item, nil, req); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.PutBatchJob([]string{"model:pending"}, "remote/job"); err != nil {
		t.Fatal(err)
	}
	settled, err := c.run(context.Background(), &assemblyBatchTestPrefetch{db: db})
	if err != nil || settled["ready"].SourceID != "ready" || settled["pending"].SourceID != "" {
		t.Fatalf("wrong settled work: %+v %v", settled, err)
	}
	if work, err := db.GetSourceBatchWork("ready", "assembly"); err != nil || work == nil {
		t.Fatalf("ready source released before consumption: %+v %v", work, err)
	}
	if work, err := db.GetSourceBatchWork("pending", "assembly"); err != nil || work == nil {
		t.Fatalf("pending source lost: %+v %v", work, err)
	}
}

func TestUnresolvedSourceAssemblyBlocksChangedInputBeforeAnyModelCall(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := scraper.RawItem{SourceID: "source", Source: "vendor", Title: "New evidence", Content: "Changed source evidence."}
	_, _, err := db.ClaimSourceBatchWork(storage.SourceBatchWork{SourceID: item.SourceID, Stage: "assembly", InputKey: "old-input", RequestKey: "old-request", Payload: "old-snapshot"})
	if err != nil {
		t.Fatal(err)
	}
	client := &briefScriptedLLM{}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	err = p.processItem(context.Background(), item)
	if !errors.Is(err, errAssemblyBatchDeferred) || len(client.prompts) != 0 {
		t.Fatalf("changed source proceeded before old assembly settled: calls=%d err=%v", len(client.prompts), err)
	}
}

func TestAssemblyBatchCaptureReusesCurrentPaidCacheForAnySource(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := scraper.RawItem{SourceID: "source", Source: "vendor", Title: "Vendor notice", Content: "An independent vendor notice."}
	ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{SourceID: item.SourceID, Stage: "assembly"})
	probe := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	if _, err := NewBriefAssembler(probe).Assemble(ctx, item, nil, nil); err != nil {
		t.Fatal(err)
	}
	live := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	cached := llm.NewCachedClient(live, "m", db, quietLogger())
	var seed generatedBrief
	if err := cached.GenerateStructured(ctx, probe.prompts[0], probe.systems[0], briefResponseSchema, &seed); err != nil {
		t.Fatal(err)
	}
	captures := 0
	capture := assemblyBatchCapture(func(_ scraper.RawItem, _ *ExtractionResult, _ llm.Request) error { captures++; return nil })
	_, err := NewBriefAssembler(cached).Assemble(context.WithValue(ctx, assemblyBatchCaptureKey{}, capture), item, nil, nil)
	if err != nil || captures != 0 || len(live.prompts) != 1 {
		t.Fatalf("current cached assembly not reused: captures=%d calls=%d err=%v", captures, len(live.prompts), err)
	}
}

func TestAssemblyBatchCollectorFencesOverlappingSourcesAcrossChunks(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	p := New(Config{DB: db, LLMClient: &briefScriptedLLM{}, Logger: quietLogger()})
	first := scraper.RawItem{SourceID: "first", Source: "vendor", Title: "First notice", Content: "CVE-2099-1001 affects a product.", BodyCVEsAreSubjects: true}
	second := scraper.RawItem{SourceID: "second", Source: "vendor", Title: "Second notice", Content: "CVE-2099-1001 affects another product.", BodyCVEsAreSubjects: true}
	schema := llm.MustSchemaOf[generatedBrief]()
	req := llm.Request{Prompt: "first", JSON: true, Structured: true, Schema: schema, Metadata: llm.CallMetadata{SourceID: "first", Stage: "assembly"}}
	if err := newAssemblyBatchCollector(p, assemblyTestKeyer{}).capture(first, nil, req); err != nil {
		t.Fatal(err)
	}
	req.Prompt = "second"
	req.Metadata.SourceID = "second"
	if err := newAssemblyBatchCollector(p, assemblyTestKeyer{}).capture(second, nil, req); !errors.Is(err, errAssemblyBatchDeferred) {
		t.Fatalf("overlap across chunks was not deferred: %v", err)
	}
	if work, err := db.GetSourceBatchWork("second", "assembly"); err != nil || work != nil {
		t.Fatalf("conflicting cross-chunk work persisted: %+v %v", work, err)
	}
}
