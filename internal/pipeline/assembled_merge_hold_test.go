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

type rejectingMergeRetirementPublisher struct {
	sameIncidentRetirementPublisher
}

func (*rejectingMergeRetirementPublisher) ValidatePublication(string) error {
	return errors.New("reject assembled snapshot")
}

func TestSyntheticAssembledHoldSurvivesReopenWithoutPaidWork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	p := newDedupTestPipeline(t, db)
	p.autoPublish = true
	pub := &rejectingMergeRetirementPublisher{}
	p.publisher = pub
	first := &storage.Draft{ID: "canonical", Status: storage.StatusApproved, Source: "vendor", BriefYAML: "id: canonical-brief\nslug: canonical\ntitle: Canonical\nsummary: Existing\ncontent: Existing narrative.\n", CreatedAt: time.Now()}
	second := &storage.Draft{ID: "duplicate", Status: storage.StatusApproved, Source: "vendor", BriefYAML: "id: duplicate-brief\nslug: duplicate\ntitle: Duplicate\nsummary: More\ncontent: More narrative.\naffected_os: [Windows]\n", CreatedAt: time.Now()}
	for _, d := range []*storage.Draft{first, second} {
		if err := db.CreateDraft(d); err != nil {
			t.Fatal(err)
		}
	}
	item := scraper.RawItem{SourceID: "vendor:new", Source: "vendor", Title: "New", URL: "https://example.com/new", Content: strings.Repeat("Original source evidence. ", 12), Enriched: true}
	item.Revision = item.ContentRevision()
	incoming := "id: incoming\ntitle: Incoming\ncontent: Incoming candidate.\n"
	state := processingCandidate{AttemptID: "attempt-original", Item: item, BriefYAML: incoming, Extraction: &ExtractionResult{AffectedProducts: []string{"Widget"}}}
	key := p.processingInputKey(item)
	if err := p.saveCandidate(key, state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	err = p.convergeSameIncidentDrafts(llm.WithCallMetadata(context.Background(), llm.CallMetadata{AttemptID: "attempt-original"}), []sameIncidentMatch{{draft: first}, {draft: second}}, incoming, item)
	if !errors.Is(err, errMergeReviewRequired) {
		t.Fatalf("held merge: %v", err)
	}
	if len(pub.retired) != 0 || pub.flushes != 0 {
		t.Fatal("retired a duplicate after held merge")
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("missing held checkpoint: %v", err)
	}
	var saved processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &saved); err != nil {
		t.Fatal(err)
	}
	if !saved.ReviewHold || !strings.Contains(cp.Payload, "Incoming candidate.") || !strings.Contains(cp.Payload, "Windows") {
		t.Fatalf("hold lost candidate or intermediate evidence: %+v", saved)
	}
	if _, ok, err := db.PipelineQuarantineReason(item.SourceID); err != nil || !ok {
		t.Fatalf("no operator-visible real-source hold: %v", err)
	}
	if _, ok, err := db.PipelineQuarantineReason(""); err != nil || ok {
		t.Fatal("unexpected empty-source quarantine")
	}
	seen, err := db.HasSeenRevision(item.SourceID, item.Revision)
	if err != nil || seen {
		t.Fatalf("held source seen=%v err=%v", seen, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	calls := 0
	client := shutdownStageLLM{generate: func(context.Context, string, string) (string, error) {
		calls++
		return "", errors.New("unexpected provider call")
	}, generateJSON: func(context.Context, string, string, any) error {
		calls++
		return errors.New("unexpected provider call")
	}}
	p = New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("restart bought %d calls", calls)
	}
}

func TestSyntheticHoldDoesNotOverwriteSameInputNewerAttempt(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	p := newDedupTestPipeline(t, db)
	p.autoPublish = true
	p.publisher = &rejectingMergeRetirementPublisher{}
	first := &storage.Draft{ID: "canonical", Status: storage.StatusApproved, Source: "vendor", BriefYAML: "id: canonical-brief\nslug: canonical\ntitle: Canonical\n", CreatedAt: time.Now()}
	second := &storage.Draft{ID: "duplicate", Status: storage.StatusApproved, Source: "vendor", BriefYAML: "id: duplicate-brief\nslug: duplicate\ntitle: Duplicate\naffected_os: [Windows]\n", CreatedAt: time.Now()}
	for _, d := range []*storage.Draft{first, second} {
		if err := db.CreateDraft(d); err != nil {
			t.Fatal(err)
		}
	}
	item := scraper.RawItem{SourceID: "vendor:new", Source: "vendor", Title: "New", Content: "source evidence", Enriched: true}
	state := processingCandidate{AttemptID: "newer-attempt", Item: item, BriefYAML: "newer paid candidate"}
	key := p.processingInputKey(item)
	if err := p.saveCandidate(key, state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	before, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil {
		t.Fatal(err)
	}
	err = p.convergeSameIncidentDrafts(llm.WithCallMetadata(context.Background(), llm.CallMetadata{AttemptID: "older-attempt"}), []sameIncidentMatch{{draft: first}, {draft: second}}, "older candidate", item)
	if err == nil {
		t.Fatal("expected stale ownership error")
	}
	after, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || after == nil || *after != *before {
		t.Fatalf("newer checkpoint changed: %+v %v", after, err)
	}
	if _, ok, err := db.PipelineQuarantineReason(item.SourceID); err != nil || ok {
		t.Fatalf("stale attempt created review hold: %v %v", ok, err)
	}
}

func TestRealSourceAssembledHoldDoesNotIndexSource(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	p := newDedupTestPipeline(t, db)
	p.autoPublish = true
	p.publisher = &rejectingPublicationValidator{}
	base := "id: brief-existing\nslug: existing\ntitle: WidgetServer advisory\nsummary: Existing\ncontent: Existing coverage.\naffected_vendors: [Acme]\naffected_products: [WidgetServer]\ncves: [CVE-2026-9999]\n"
	if err := db.CreateDraft(&storage.Draft{ID: "canonical", Status: storage.StatusApproved, Source: "nvd", BriefYAML: base, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	item := scraper.RawItem{SourceID: "vendor:held", Source: "vendor", Title: "WidgetServer CVE-2026-9999", URL: "https://example.com/held"}
	incoming := base + "affected_os: [Windows]\n"
	handled, err := p.mergeSameWeekAssembledProductBrief(incoming, item, []string{"CVE-2026-9999"}, &ExtractionResult{AffectedVendors: []string{"Acme"}, AffectedProducts: []string{"WidgetServer"}})
	if handled || !errors.Is(err, errMergeReviewRequired) {
		t.Fatalf("held assembled merge: handled=%v err=%v", handled, err)
	}
	entries, err := db.FindByCVE("CVE-2026-9999")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.SourceID == item.SourceID {
			t.Fatal("held source indexed")
		}
	}
	held, reason, ok, err := db.PipelineQuarantineEvidence(item.SourceID)
	if err != nil || !ok || !strings.Contains(held, "Windows") || !strings.Contains(reason, "public feed contract") {
		t.Fatalf("held evidence missing: %v %v", ok, err)
	}
}

type changingMergeRetirementPublisher struct {
	sameIncidentRetirementPublisher
	db *storage.DB
}

func (p *changingMergeRetirementPublisher) ValidatePublication(string) error {
	if err := p.db.UpdateDraftYAML("canonical", "id: canonical-brief\nslug: canonical\ntitle: Changed while checking\n"); err != nil {
		return err
	}
	return errors.New("reject assembled snapshot")
}
func TestSyntheticHoldBindsTargetSnapshotUsedForMerge(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	p := newDedupTestPipeline(t, db)
	p.autoPublish = true
	p.publisher = &changingMergeRetirementPublisher{db: db}
	first := &storage.Draft{ID: "canonical", Status: storage.StatusApproved, Source: "vendor", BriefYAML: "id: canonical-brief\nslug: canonical\ntitle: Canonical\n", CreatedAt: time.Now()}
	second := &storage.Draft{ID: "duplicate", Status: storage.StatusApproved, Source: "vendor", BriefYAML: "id: duplicate-brief\nslug: duplicate\ntitle: Duplicate\naffected_os: [Windows]\n", CreatedAt: time.Now()}
	for _, d := range []*storage.Draft{first, second} {
		if err := db.CreateDraft(d); err != nil {
			t.Fatal(err)
		}
	}
	expected, err := p.mergeTargetKey(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	item := scraper.RawItem{SourceID: "vendor:new", Source: "vendor", Content: "source evidence", Enriched: true}
	state := processingCandidate{AttemptID: "attempt-original", Item: item, BriefYAML: "candidate"}
	key := p.processingInputKey(item)
	if err := p.saveCandidate(key, state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	err = p.convergeSameIncidentDrafts(llm.WithCallMetadata(context.Background(), llm.CallMetadata{AttemptID: "attempt-original"}), []sameIncidentMatch{{draft: first}, {draft: second}}, "candidate", item)
	if !errors.Is(err, errMergeReviewRequired) {
		t.Fatalf("hold: %v", err)
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("checkpoint: %v", err)
	}
	var saved processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.MergeTargetKey != expected {
		t.Fatal("hold was bound to newer target instead of snapshot used for the rejected merge")
	}
}
