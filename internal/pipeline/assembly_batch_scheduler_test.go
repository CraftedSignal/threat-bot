package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

type assemblySchedulerFixture struct {
	*readinessClient
	db             *storage.DB
	response       string
	pending        bool
	onPrefetch     func()
	batches        [][]llm.Request
	liveAssemblies int
}

func (f *assemblySchedulerFixture) StructuredAssemblyKey(req llm.Request, store llm.CacheStore) (string, error) {
	if store != f.db {
		return "", fmt.Errorf("different store")
	}
	schema, err := json.Marshal(req.Schema)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(req.Prompt+"\x00"+req.System+"\x00"+string(schema)))), nil
}
func (f *assemblySchedulerFixture) Prefetch(_ context.Context, reqs []llm.Request) {
	f.batches = append(f.batches, append([]llm.Request(nil), reqs...))
	if f.onPrefetch != nil {
		f.onPrefetch()
	}
	if f.pending {
		return
	}
	for _, req := range reqs {
		key, _ := f.StructuredAssemblyKey(req, f.db)
		_ = f.db.PutLLMCache(key, f.response)
	}
}
func (f *assemblySchedulerFixture) Cached(req llm.Request, out any) bool {
	key, _ := f.StructuredAssemblyKey(req, f.db)
	raw, ok, err := f.db.GetLLMCache(key)
	return err == nil && ok && llm.DecodeStructured(raw, out) == nil
}
func (f *assemblySchedulerFixture) CachedStructured(_ context.Context, prompt, system string, schema *llm.Schema, out any) (bool, error) {
	req := llm.Request{Prompt: prompt, System: system, JSON: true, Structured: true, Schema: schema, Metadata: llm.CallMetadata{Stage: "assembly", SourceID: "unused"}}
	key, _ := f.StructuredAssemblyKey(req, f.db)
	raw, ok, err := f.db.GetLLMCache(key)
	if err != nil || !ok {
		return false, err
	}
	if err := llm.DecodeStructured(raw, out); err != nil {
		return false, err
	}
	return true, nil
}
func (f *assemblySchedulerFixture) GenerateStructured(_ context.Context, _, _ string, _ *llm.Schema, _ any) error {
	f.liveAssemblies++
	return fmt.Errorf("unexpected paid live assembly")
}
func (f *assemblySchedulerFixture) Release() {}

func TestAssemblySchedulerBatchesIndependentItemsBeforeGrounding(t *testing.T) {
	p, base, checks := newReadinessPipeline(t)
	fixture := &assemblySchedulerFixture{readinessClient: base, db: p.db, response: wireJSON(t, validWindowsPathBriefYAML)}
	p.assembler.client = fixture
	p.batchAssembly = true
	items := []scraper.RawItem{readySigma("first"), readySigma("second")}
	if err := p.Process(context.Background(), items); err != nil {
		t.Fatal(err)
	}
	if len(fixture.batches) != 1 || len(fixture.batches[0]) != 2 || fixture.liveAssemblies != 0 {
		t.Fatalf("assembly not batched: batches=%v live=%d", len(fixture.batches), fixture.liveAssemblies)
	}
	if *checks == 0 {
		t.Fatal("batched candidates skipped independent grounding")
	}
	for _, item := range items {
		if work, err := p.db.GetSourceBatchWork(item.SourceID, "assembly"); err != nil || work != nil {
			t.Fatalf("settled source not released: %+v %v", work, err)
		}
	}
}

func TestAssemblySchedulerPendingJobNeverGroundsOrPublishes(t *testing.T) {
	p, base, checks := newReadinessPipeline(t)
	fixture := &assemblySchedulerFixture{readinessClient: base, db: p.db, pending: true}
	p.assembler.client = fixture
	p.batchAssembly = true
	item := readySigma("pending")
	if err := p.Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	if len(fixture.batches) != 1 || fixture.liveAssemblies != 0 || *checks != 0 {
		t.Fatalf("pending assembly advanced or went live: batches=%d live=%d checks=%d", len(fixture.batches), fixture.liveAssemblies, *checks)
	}
	if seen, err := p.db.HasSeen(item.SourceID); err != nil || seen {
		t.Fatalf("pending item consumed: %v %v", seen, err)
	}
	if work, err := p.db.GetSourceBatchWork(item.SourceID, "assembly"); err != nil || work == nil {
		t.Fatalf("pending source ownership lost: %+v %v", work, err)
	}
}

func TestUnresolvedAssemblySkipsEarlierPaidPrefetchStages(t *testing.T) {
	p, _ := batchTestPipeline(t)
	item := batchItem("queued")
	_, _, err := p.db.ClaimSourceBatchWork(storage.SourceBatchWork{SourceID: item.SourceID, Stage: "assembly", InputKey: "old-input", RequestKey: "old-request", Payload: "old-snapshot"})
	if err != nil {
		t.Fatal(err)
	}
	plan := p.planPrefetch(context.Background(), []scraper.RawItem{item})
	if len(plan.qualityRequests) != 0 || len(plan.extractionRequests) != 0 || len(plan.candidates) != 0 {
		t.Fatalf("unresolved assembly caused earlier paid work: quality=%d extraction=%d candidates=%d", len(plan.qualityRequests), len(plan.extractionRequests), len(plan.candidates))
	}
}

func TestAssemblySchedulerSettlesOldRequestBeforeChangedSource(t *testing.T) {
	p, base, checks := newReadinessPipeline(t)
	fixture := &assemblySchedulerFixture{readinessClient: base, db: p.db, pending: true, response: wireJSON(t, validWindowsPathBriefYAML)}
	p.assembler.client = fixture
	p.batchAssembly = true
	old := readySigma("source")
	if err := p.Process(context.Background(), []scraper.RawItem{old}); err != nil {
		t.Fatal(err)
	}
	changed := old
	changed.Content += " New corrected evidence."
	changed.Title = "Corrected source"
	fixture.pending = false
	if err := p.Process(context.Background(), []scraper.RawItem{changed}); err != nil {
		t.Fatal(err)
	}
	if len(fixture.batches) != 2 || fixture.batches[0][0].Prompt != fixture.batches[1][0].Prompt || fixture.liveAssemblies != 0 || *checks != 0 {
		t.Fatalf("old request not settled before changed input: batches=%d live=%d checks=%d", len(fixture.batches), fixture.liveAssemblies, *checks)
	}
	work, err := p.db.GetSourceBatchWork(changed.SourceID, "assembly")
	if err != nil || work == nil {
		t.Fatalf("changed source not retained for new batch: %+v %v", work, err)
	}
	if err := p.Process(context.Background(), []scraper.RawItem{changed}); err != nil {
		t.Fatal(err)
	}
	if len(fixture.batches) != 3 || fixture.batches[2][0].Prompt == fixture.batches[0][0].Prompt || fixture.liveAssemblies != 0 || *checks == 0 {
		t.Fatalf("changed source did not safely resume: batches=%d live=%d checks=%d", len(fixture.batches), fixture.liveAssemblies, *checks)
	}
}

func TestAssemblySchedulerDefersOverlappingCVEsWhileEarlierJobPending(t *testing.T) {
	p, base, checks := newReadinessPipeline(t)
	p.cveVerifier, p.cveEnricher = nil, nil
	fixture := &assemblySchedulerFixture{readinessClient: base, db: p.db, pending: true}
	p.assembler.client = fixture
	p.batchAssembly = true
	first, second := readySigma("first"), readySigma("second")
	first.Title = "CVE-2099-1001 first advisory"
	second.Title = "CVE-2099-1001 follow-up"
	if err := p.Process(context.Background(), []scraper.RawItem{first, second}); err != nil {
		t.Fatal(err)
	}
	if len(fixture.batches) != 1 || len(fixture.batches[0]) != 1 || fixture.batches[0][0].Metadata.SourceID != first.SourceID || fixture.liveAssemblies != 0 || *checks != 0 {
		t.Fatalf("overlapping sources scheduled or published: batches=%v live=%d checks=%d", len(fixture.batches), fixture.liveAssemblies, *checks)
	}
	if work, err := p.db.GetSourceBatchWork(second.SourceID, "assembly"); err != nil || work != nil {
		t.Fatalf("overlapping second source was reserved: %+v %v", work, err)
	}
	if seen, err := p.db.HasSeen(second.SourceID); err != nil || seen {
		t.Fatalf("overlapping second source consumed: %v %v", seen, err)
	}
}

func TestAssemblyIdentityRemainsReservedUntilGroundedSourceIsIndexed(t *testing.T) {
	p, base, checks := newReadinessPipeline(t)
	original := base.generateJSON
	base.generateJSON = func(ctx context.Context, prompt, system string, out any) error {
		if system == groundingSystem {
			source := llm.CallMetadataFromContext(ctx).SourceID
			work, err := p.db.GetSourceBatchWork(source, "assembly")
			if err != nil || work == nil {
				t.Errorf("source identity released before grounding: %+v %v", work, err)
			}
		}
		return original(ctx, prompt, system, out)
	}
	fixture := &assemblySchedulerFixture{readinessClient: base, db: p.db, response: wireJSON(t, validWindowsPathBriefYAML)}
	p.assembler.client = fixture
	p.batchAssembly = true
	if err := p.Process(context.Background(), []scraper.RawItem{readySigma("source")}); err != nil {
		t.Fatal(err)
	}
	if *checks != 1 {
		t.Fatalf("independent grounding count=%d", *checks)
	}
}

func TestAssemblyIdentityStaysHeldWhenGroundingIsUnavailable(t *testing.T) {
	p, base, _ := newReadinessPipeline(t)
	base.generateJSON = func(_ context.Context, _, system string, _ any) error {
		if system == groundingSystem {
			return fmt.Errorf("temporary grounding failure")
		}
		return fmt.Errorf("unexpected call")
	}
	fixture := &assemblySchedulerFixture{readinessClient: base, db: p.db, response: wireJSON(t, validWindowsPathBriefYAML)}
	p.assembler.client = fixture
	p.batchAssembly = true
	first, second := readySigma("first"), readySigma("second")
	first.Title = "Same incident"
	second.Title = "Same incident"
	if err := p.Process(context.Background(), []scraper.RawItem{first}); err != nil {
		t.Fatal(err)
	}
	if work, err := p.db.GetSourceBatchWork(first.SourceID, "assembly"); err != nil || work == nil {
		t.Fatalf("unresolved grounding lost identity fence: %+v %v", work, err)
	}
	if err := p.Process(context.Background(), []scraper.RawItem{second}); err != nil {
		t.Fatal(err)
	}
	if len(fixture.batches) != 1 || fixture.liveAssemblies != 0 {
		t.Fatalf("overlapping source bought work before grounding settled: batches=%d live=%d", len(fixture.batches), fixture.liveAssemblies)
	}
	if work, err := p.db.GetSourceBatchWork(second.SourceID, "assembly"); err != nil || work != nil {
		t.Fatalf("overlapping source reserved: %+v %v", work, err)
	}
}

func TestIdlePollReleasesCompletedSourceFenceAfterCrash(t *testing.T) {
	p, _, _ := newReadinessPipeline(t)
	item := readySigma("completed")
	item.Revision = item.ContentRevision()
	work := storage.SourceBatchWork{SourceID: item.SourceID, Stage: "assembly", Revision: item.Revision, InputKey: "input", RequestKey: "paid", Payload: "snapshot"}
	if _, ok, err := p.db.ClaimSourceBatchWorkWithIdentities(work, []string{"incident"}); err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	if err := p.db.PutLLMCache(work.RequestKey, `{"score":4}`); err != nil {
		t.Fatal(err)
	}
	if err := p.db.MarkSeenRevision(item.SourceID, item.Source, item.Title, item.Revision); err != nil {
		t.Fatal(err)
	}
	if err := p.Process(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if got, err := p.db.GetSourceBatchWork(item.SourceID, "assembly"); err != nil || got != nil {
		t.Fatalf("idle poll left completed source fenced: %+v %v", got, err)
	}
}

func TestAssemblySchedulerCancellationKeepsSourceOwnership(t *testing.T) {
	p, base, checks := newReadinessPipeline(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fixture := &assemblySchedulerFixture{readinessClient: base, db: p.db, pending: true, onPrefetch: cancel}
	p.assembler.client = fixture
	p.batchAssembly = true
	item := readySigma("cancelled")
	err := p.Process(ctx, []scraper.RawItem{item})
	if !errors.Is(err, context.Canceled) || fixture.liveAssemblies != 0 || *checks != 0 {
		t.Fatalf("cancellation advanced paid work: live=%d checks=%d err=%v", fixture.liveAssemblies, *checks, err)
	}
	if work, err := p.db.GetSourceBatchWork(item.SourceID, "assembly"); err != nil || work == nil {
		t.Fatalf("cancelled source lost ownership: %+v %v", work, err)
	}
	if seen, err := p.db.HasSeen(item.SourceID); err != nil || seen {
		t.Fatalf("cancelled source consumed: %v %v", seen, err)
	}
}

func TestOverlappingOutstandingAssemblySkipsPaidEarlierStages(t *testing.T) {
	p, _ := batchTestPipeline(t)
	first := batchItem("first")
	first.Title = "CVE-2099-1001 advisory"
	req := llm.Request{Prompt: "first", JSON: true, Structured: true, Schema: llm.MustSchemaOf[generatedBrief](), Metadata: llm.CallMetadata{SourceID: first.SourceID, Stage: "assembly"}}
	if err := newAssemblyBatchCollector(p, assemblyTestKeyer{}).capture(first, nil, req); err != nil {
		t.Fatal(err)
	}
	second := batchItem("second")
	second.Title = "follow-up"
	second.Content += " CVE-2099-1001"
	second.BodyCVEsAreSubjects = true
	plan := p.planPrefetch(context.Background(), []scraper.RawItem{second})
	if len(plan.qualityRequests) != 0 || len(plan.extractionRequests) != 0 || len(plan.candidates) != 0 {
		t.Fatalf("overlapping source prefetched paid work: quality=%d extraction=%d candidates=%d", len(plan.qualityRequests), len(plan.extractionRequests), len(plan.candidates))
	}
	if err := p.processItem(context.Background(), second); !errors.Is(err, errAssemblyBatchDeferred) {
		t.Fatalf("overlapping source did not wait for existing work: %v", err)
	}
}

func TestAssemblyBatchCompletionRestoresNormalDedupForLaterSource(t *testing.T) {
	p, base, _ := newReadinessPipeline(t)
	fixture := &assemblySchedulerFixture{readinessClient: base, db: p.db, response: wireJSON(t, validWindowsPathBriefYAML)}
	p.assembler.client = fixture
	p.batchAssembly = true
	first, second := readySigma("first"), readySigma("second")
	first.Title = "Same concrete incident"
	second.Title = first.Title
	if err := p.Process(context.Background(), []scraper.RawItem{first}); err != nil {
		t.Fatal(err)
	}
	if err := p.Process(context.Background(), []scraper.RawItem{second}); err != nil {
		t.Fatal(err)
	}
	if len(fixture.batches) != 1 || fixture.liveAssemblies != 0 {
		t.Fatalf("completed incident bought duplicate assembly: batches=%d live=%d", len(fixture.batches), fixture.liveAssemblies)
	}
}

func TestHistoricalCVEReferenceDoesNotBlockUnrelatedSource(t *testing.T) {
	p, _ := batchTestPipeline(t)
	first := batchItem("first")
	first.Title = "CVE-2099-1001 advisory"
	req := llm.Request{Prompt: "first", JSON: true, Structured: true, Schema: llm.MustSchemaOf[generatedBrief](), Metadata: llm.CallMetadata{SourceID: first.SourceID, Stage: "assembly"}}
	if err := newAssemblyBatchCollector(p, assemblyTestKeyer{}).capture(first, nil, req); err != nil {
		t.Fatal(err)
	}
	second := batchItem("second")
	second.Title = "Different incident"
	second.Content += " Background comparison: CVE-2099-1001."
	plan := p.planPrefetch(context.Background(), []scraper.RawItem{second})
	if len(plan.qualityRequests) == 0 && len(plan.extractionRequests) == 0 && len(plan.candidates) == 0 {
		t.Fatal("background reference blocked unrelated source")
	}
}
