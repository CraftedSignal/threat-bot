package pipeline

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

func admissionPipeline(t *testing.T, gate *paidadmission.Gate) (*Pipeline, *readinessClient, *int) {
	t.Helper()
	base, f, checks := newReadinessPipeline(t)
	return New(Config{DB: base.db, LLMClient: f, QualityThreshold: 1, MaxGroundingAttempts: 2, Logger: quietLogger(), PaidAdmission: gate, RetryBackoff: -1}), f, checks
}
func admissionGroundingCount(t *testing.T, db *storage.DB, id string) int {
	t.Helper()
	path, err := db.PublicationJournalPath()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var n int
	err = raw.QueryRow(`SELECT attempts FROM grounding_attempts WHERE source_id=?`, id).Scan(&n)
	if err != nil && err != sql.ErrNoRows {
		t.Fatal(err)
	}
	return n
}
func TestPublicationHoldRetainsRawAndCandidateState(t *testing.T) {
	gate := paidadmission.New()
	p, f, checks := admissionPipeline(t, gate)
	candidate := readySigma("saved")
	fresh := batchItem("rejected")
	state := processingCandidate{Item: candidate, BriefYAML: validWindowsPathBriefYAML, PolicyKey: p.processingPolicyKey(), GroundingAttemptCount: 1}
	if err := p.saveCandidate(p.processingInputKey(candidate), state, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.db.RecordGroundingAttempt(candidate.SourceID); err != nil {
		t.Fatal(err)
	}
	before, err := p.db.GetProcessingCheckpoint(candidate.SourceID)
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Date(2026, 12, 12, 1, 0, 0, 0, time.UTC)
	if err = p.db.CommitPolledIngestion("retained-source", stamp, "cursor-kept", nil); err != nil {
		t.Fatal(err)
	}
	if err = p.Process(context.Background(), []scraper.RawItem{candidate, fresh}); !errors.Is(err, paidadmission.ErrDeferred) {
		t.Fatalf("held process: %v", err)
	}
	after, err := p.db.GetProcessingCheckpoint(candidate.SourceID)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("held checkpoint changed: before%+v after%+v err%v", before, after, err)
	}
	if admissionGroundingCount(t, p.db, candidate.SourceID) != 1 || *checks != 0 || f.cache.live != 0 || len(f.cache.batches) != 0 {
		t.Fatal("held process spent/reset attempts or admitted provider work")
	}
	for _, item := range []scraper.RawItem{candidate, fresh} {
		retained, err := p.db.IngestionCandidateForRevision(item.SourceID, item.ContentRevision())
		if err != nil || retained == nil {
			t.Fatalf("raw input lost: %s %v", item.SourceID, err)
		}
		item.Revision = item.ContentRevision()
		want, _ := json.Marshal(item)
		if retained.Payload != string(want) {
			t.Fatal("raw payload changed")
		}
		if seen, err := p.db.HasSeen(item.SourceID); err != nil || seen {
			t.Fatalf("held item consumed: %v %v", seen, err)
		}
	}
	cursor, err := p.db.GetScraperState("retained-source")
	if err != nil || cursor == nil || cursor.Cursor != "cursor-kept" || !cursor.LastPoll.Equal(stamp) {
		t.Fatalf("source cursor advanced/lost: %+v %v", cursor, err)
	}
}

// Only the provider/collector boundary is faked. Pipeline must explicitly
// request typed acceptance; durable SQLite cache writes make that observable.
type admissionCollector struct {
	*readinessClient
	db                   *storage.DB
	recovered, submitted int
	types                []string
}

func (c *admissionCollector) Prefetch(context.Context, []llm.Request) { c.submitted++ }
func (c *admissionCollector) Recover(ctx context.Context, reqs []llm.Request) {
	c.recovered++
	c.readinessClient.Prefetch(ctx, reqs)
}
func (c *admissionCollector) Cached(req llm.Request, out any) bool {
	switch out.(type) {
	case *QualityScore:
		c.types = append(c.types, "quality")
	case *ExtractionResult:
		c.types = append(c.types, "extraction")
	default:
		return false
	}
	if !c.readinessClient.Cached(req, out) {
		return false
	}
	if v, ok := out.(llm.ValidatedResponse); ok && v.ValidateLLMResponse() != nil {
		return false
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return false
	}
	key, _ := llm.RequestIdentity("model", req)
	return c.db.PutLLMCache(key, string(raw)) == nil
}
func TestHeldPipelineHarvestsExistingPaidAnswer(t *testing.T) {
	gate := paidadmission.New()
	base, f, checks := admissionPipeline(t, gate)
	collector := &admissionCollector{readinessClient: f, db: base.db}
	p := New(Config{DB: base.db, LLMClient: collector, QualityThreshold: 1, Logger: quietLogger(), PaidAdmission: gate})
	item := batchItem("already-paid")
	if err := p.Process(context.Background(), []scraper.RawItem{item}); !errors.Is(err, paidadmission.ErrDeferred) {
		t.Fatalf("held collect: %v", err)
	}
	for _, req := range []llm.Request{qualityBatchRequest(item), extractionBatchRequest(item)} {
		key, _ := llm.RequestIdentity("model", req)
		if _, ok, err := p.db.GetLLMCache(key); err != nil || !ok {
			t.Fatalf("typed paid answer not durable for %s: %v", req.Metadata.Stage, err)
		}
	}
	if collector.recovered == 0 || collector.submitted != 0 || *checks != 0 || f.cache.live != 0 {
		t.Fatalf("recovery=%d submit=%d checks=%d live=%d", collector.recovered, collector.submitted, *checks, f.cache.live)
	}
	if seen, _ := p.db.HasSeen(item.SourceID); seen {
		t.Fatal("collection consumed source")
	}
}
func TestMidCycleQuotaDefersNextStageWithoutAttempt(t *testing.T) {
	gate := paidadmission.New()
	gate.Release()
	p, f, checks := admissionPipeline(t, gate)
	prior := f.generate
	assemblies := 0
	f.generate = func(ctx context.Context, prompt, system string) (string, error) {
		assemblies++
		text, err := prior(ctx, prompt, system)
		gate.Hold()
		return text, err
	}
	item := readySigma("mid-cycle")
	if err := p.Process(context.Background(), []scraper.RawItem{item}); !errors.Is(err, paidadmission.ErrDeferred) {
		t.Fatalf("mid-cycle result: %v", err)
	}
	if assemblies != 1 || *checks != 0 || admissionGroundingCount(t, p.db, item.SourceID) != 0 {
		t.Fatalf("next stage admitted after closure: assemblies=%d checks=%d", assemblies, *checks)
	}
	if seen, _ := p.db.HasSeen(item.SourceID); seen {
		t.Fatal("mid-cycle item consumed")
	}
	cp, err := p.db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("already-paid assembly not retained: %v", err)
	}
}
func TestHeldSidePathsMakeNoPaidCall(t *testing.T) {
	gate := paidadmission.New()
	p, f, checks := admissionPipeline(t, gate)
	if _, err := p.ReconcileExploitation(context.Background(), ExploitationReconcileOptions{Limit: 10}); !errors.Is(err, paidadmission.ErrDeferred) {
		t.Fatalf("held reconciliation did not defer: %v", err)
	}
	item := batchItem("social-derived")
	item.CorroborationOnly = true
	if err := p.Process(context.Background(), []scraper.RawItem{item}); !errors.Is(err, paidadmission.ErrDeferred) {
		t.Fatal(err)
	}
	if *checks != 0 || f.cache.live != 0 || len(f.cache.batches) != 0 {
		t.Fatal("held side path admitted paid work")
	}
	if seen, _ := p.db.HasSeen(item.SourceID); seen {
		t.Fatal("held discovery input consumed")
	}
}

func TestHeldSidePathsDoNotCacheCorrelationFallback(t *testing.T) {
	gate := paidadmission.New()
	p, f, _ := admissionPipeline(t, gate)
	namer := &clusterNamer{db: p.db, llm: llm.WithPaidAdmission(f, gate)}
	ids := []string{"T1059", "T1055", "T1003"}
	if tag := namer.Name(context.Background(), ids); tag != "" {
		t.Fatalf("held correlation invented fallback: %q", tag)
	}
	if tag, err := p.db.GetCorrelationTag(hashTechniques(ids)); err != nil || tag != "" {
		t.Fatalf("held correlation cached fallback: %q %v", tag, err)
	}
}
func TestHeldSidePathsDoNotInvokeQualityFallback(t *testing.T) {
	gate := paidadmission.New()
	_, f, _ := admissionPipeline(t, gate)
	fallback := &pipelinePrefetchFake{answers: map[llm.Request]string{}}
	quality := NewQualityGateWithFallback(llm.WithPaidAdmission(f, gate), fallback, 3, quietLogger())
	_, _, err := quality.Evaluate(context.Background(), batchItem("quality-hold"))
	if !errors.Is(err, paidadmission.ErrDeferred) || fallback.live != 0 {
		t.Fatalf("held quality invoked fallback: err=%v live=%d", err, fallback.live)
	}
}
