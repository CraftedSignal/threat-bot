package pipeline

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// A candidate resumed from its checkpoint must get the duplicate decision a fresh
// candidate with the same extraction would get now. Failure modes covered:
//  1. a brief for the same CVE appeared after the checkpoint -> no second brief
//  2. the match is the candidate's own draft -> not discarded as its own duplicate
//  3. the duplicate route waits on a pending batch -> retained, checkpoint kept, same decision next time
//  4. skipped as duplicate -> checkpoint and grounding attempts gone, seen, second delivery inert
//  5. the duplicate check fails (storage) -> nothing created, retained
//  6. no match -> same work as before
//  7./8. merge checkpoints and evidence-key mismatches never reach this path (existing suites).

type resumeLLM struct {
	paid         atomic.Int32 // assembly, grounding or extraction work
	mergePending atomic.Bool
}

func (c *resumeLLM) Generate(context.Context, string, string) (string, error) {
	c.paid.Add(1)
	return resumeBriefYAML, nil
}

func (c *resumeLLM) GenerateJSON(ctx context.Context, prompt, system string, out any) error {
	if system == mergeRelevanceSystemPrompt {
		if c.mergePending.Load() {
			return &llm.PendingBatchError{Keys: []string{"merge-job"}}
		}
		return dedupRelevanceLLM{}.GenerateJSON(ctx, prompt, system, out)
	}
	if q, ok := out.(*QualityScore); ok { // the quality gate a merge-checkpoint delivery repeats
		*q = QualityScore{Credibility: 5, Actionability: 5, Novelty: 5}
		return nil
	}
	c.paid.Add(1)
	if r, ok := out.(*GroundingResult); ok {
		r.Grounded = true
	}
	return nil
}

func (c *resumeLLM) GenerateStructured(_ context.Context, _, _ string, _ *llm.Schema, out any) error {
	if q, ok := out.(*QualityScore); ok {
		*q = QualityScore{Credibility: 5, Actionability: 5, Novelty: 5}
		return nil
	}
	c.paid.Add(1)
	if r, ok := out.(*groundingReport); ok {
		r.Issues = nil
		return nil
	}
	return errUnexpectedStructured
}

var resumeBriefYAML = strings.Replace(validWindowsPathBriefYAML, "    detection:\n", "    logsource:\n      category: process_creation\n      product: windows\n    detection:\n", 1)

// A complete (not thin) brief, so the duplicate routes merge or skip rather than rebuild it.
const resumeExistingDraftYAML = "id: brief-existing\nslug: 2026-07-existing\ntitle: Existing CVE-2026-9999\n" +
	"summary: WidgetServer remote code execution flaw.\nseverity: high\npublished_at: \"2026-07-01T00:00:00Z\"\n" +
	"content: WidgetServer allows unauthenticated remote code execution tracked as CVE-2026-9999. Administrators should upgrade WidgetServer to version 2.4.1 or later and restrict access to the management interface until the update is applied.\n" +
	"action_plan:\n  immediate_actions:\n    - action: Upgrade WidgetServer to version 2.4.1 or later\n      evidence: The vendor advisory lists 2.4.1 as the fixed release\n" +
	"cves:\n  - CVE-2026-9999\naffected_vendors:\n  - Widget Corp\naffected_products:\n  - WidgetServer\n"

type resumeFixture struct {
	t      *testing.T
	db     *storage.DB
	client *resumeLLM
	cfg    Config
	item   scraper.RawItem
}

func newResumeFixture(t *testing.T, db *storage.DB) *resumeFixture {
	t.Helper()
	client := &resumeLLM{}
	f := &resumeFixture{t: t, db: db, client: client, cfg: Config{DB: db, LLMClient: client, FastLLMClient: client, QualityThreshold: 1, RetryBackoff: -time.Second, Logger: quietLogger()}}
	f.item = scraper.RawItem{
		SourceID: "exploit-db:5", Source: "exploit-db", Enriched: true,
		Title:   "New PoC for the WidgetServer flaw",
		Content: "A working exploit code / proof-of-concept for CVE-2026-9999 was released this week. " + strings.Repeat("Detail. ", 20),
	}
	return f
}

func (f *resumeFixture) pipeline() *Pipeline {
	p := New(f.cfg)
	p.cveVerifier.client = &http.Client{Transport: &mockNVDTransport{handler: func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		_ = json.NewEncoder(rec).Encode(nvdDetailResponse{Vulnerabilities: []nvdVulnerability{{CVE: nvdCVEDetail{ID: req.URL.Query().Get("cveId")}}}})
		return rec.Result(), nil
	}}}
	return p
}

// checkpoint writes the candidate exactly as an interrupted fresh run leaves it.
func (f *resumeFixture) checkpoint() {
	f.t.Helper()
	p := f.pipeline()
	state := processingCandidate{
		Item: f.item, Extraction: &ExtractionResult{CVEs: []string{"CVE-2026-9999"}, AffectedProducts: []string{"WidgetServer"}},
		BriefYAML: resumeBriefYAML, Score: 5, Confidence: 1, GroundingAttemptCount: 1,
	}
	if err := p.saveCandidate(p.processingInputKey(f.item), state, time.Time{}); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.db.RecordGroundingAttempt(f.item.SourceID); err != nil {
		f.t.Fatal(err)
	}
}

func (f *resumeFixture) existingDraft(indexed storage.ContentIndexEntry, sourceIDs string) {
	f.t.Helper()
	if err := f.db.CreateDraft(&storage.Draft{ID: "draft-existing", Status: storage.StatusApproved, Source: "nvd", SourceIDs: sourceIDs, BriefYAML: resumeExistingDraftYAML, CreatedAt: time.Now()}); err != nil {
		f.t.Fatal(err)
	}
	indexed.DraftID, indexed.CreatedAt = "draft-existing", time.Now()
	if err := f.db.IndexContent(&indexed); err != nil {
		f.t.Fatal(err)
	}
}

func (f *resumeFixture) cveIndexed() {
	f.existingDraft(storage.ContentIndexEntry{CVEID: "CVE-2026-9999", SourceID: "nvd:9999", Source: "nvd", CVEContext: `{"has_exploit":false,"has_patch":false,"active_exploitation":false}`}, `["nvd:9999"]`)
}

func (f *resumeFixture) draftCount() int {
	n := 0
	for _, status := range []string{storage.StatusPending, storage.StatusApproved, storage.StatusRejected} {
		for _, err := range f.db.DraftsWithStatus(status) {
			if err != nil {
				f.t.Fatal(err)
			}
			n++
		}
	}
	return n
}

func (f *resumeFixture) wantConsumed() {
	f.t.Helper()
	if seen, err := f.db.HasSeenRevision(f.item.SourceID, f.item.ContentRevision()); err != nil || !seen {
		f.t.Fatalf("duplicate not marked seen: %v %v", seen, err)
	}
	if cp, err := f.db.GetProcessingCheckpoint(f.item.SourceID); err != nil || cp != nil {
		f.t.Fatalf("checkpoint survived the duplicate skip: %+v %v", cp, err)
	}
	if n, err := f.db.RecordGroundingAttempt(f.item.SourceID); err != nil || n != 1 {
		f.t.Fatalf("grounding attempts survived the duplicate skip: next=%d %v", n, err)
	}
}

// Mode 1 (post-extraction route, merge in place) and mode 4 (second delivery inert).
func TestResumedCandidateMergesIntoBriefCreatedAfterCheckpoint(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	f := newResumeFixture(t, db)
	f.checkpoint()
	f.cveIndexed() // the first source finished while this one waited
	if err := f.pipeline().processItem(context.Background(), f.item); err != nil {
		t.Fatal(err)
	}
	if got := f.draftCount(); got != 1 {
		t.Fatalf("resumed candidate created a second brief: %d drafts", got)
	}
	f.wantConsumed()
	if got := f.client.paid.Load(); got != 0 {
		t.Fatalf("duplicate resume spent %d paid calls", got)
	}
	if err := f.pipeline().processItem(context.Background(), f.item); err != nil || f.draftCount() != 1 || f.client.paid.Load() != 0 {
		t.Fatalf("second delivery was not inert: %v", err)
	}
}

// Mode 1 (pre-extraction route, skip): identical syndicated content from another source.
func TestResumedCandidateSkipsCrossSourceDuplicate(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	f := newResumeFixture(t, db)
	f.checkpoint()
	f.existingDraft(storage.ContentIndexEntry{SourceID: "nvd:9999", Source: "nvd", ContentHash: NormalizeContentHash(f.item.Title, f.item.Content)}, `["nvd:9999"]`)
	if err := f.pipeline().processItem(context.Background(), f.item); err != nil {
		t.Fatal(err)
	}
	if got := f.draftCount(); got != 1 {
		t.Fatalf("resumed candidate created a second brief: %d drafts", got)
	}
	f.wantConsumed()
	if got := f.client.paid.Load(); got != 0 {
		t.Fatalf("duplicate resume spent %d paid calls", got)
	}
}

// Mode 3: the merge needs a batch result that is not there yet.
func TestResumedCandidateWaitingOnMergeBatchIsRetained(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	f := newResumeFixture(t, db)
	f.checkpoint()
	f.cveIndexed()
	f.client.mergePending.Store(true)
	if err := f.pipeline().processItem(context.Background(), f.item); err != nil {
		t.Fatal(err)
	}
	if f.draftCount() != 1 {
		t.Fatalf("a brief was created while the duplicate route waited: %d drafts", f.draftCount())
	}
	if seen, _ := db.HasSeen(f.item.SourceID); seen {
		t.Fatal("candidate consumed while its merge was pending")
	}
	if cp, err := db.GetProcessingCheckpoint(f.item.SourceID); err != nil || cp == nil {
		t.Fatalf("paid work lost while the merge was pending: %+v %v", cp, err)
	}
	f.client.mergePending.Store(false) // the batch result arrives
	if err := f.pipeline().processItem(context.Background(), f.item); err != nil {
		t.Fatal(err)
	}
	if f.draftCount() != 1 {
		t.Fatalf("next delivery created a second brief: %d drafts", f.draftCount())
	}
	if seen, _ := db.HasSeenRevision(f.item.SourceID, f.item.ContentRevision()); !seen {
		t.Fatal("next delivery did not reach the merge decision")
	}
}

// Mode 2: the only match is a draft this very source produced.
func TestResumedCandidateIsNotItsOwnDuplicate(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	f := newResumeFixture(t, db)
	f.item.URL = "https://example.test/exploit/5"
	f.checkpoint()
	own := storage.ContentIndexEntry{SourceID: f.item.SourceID, Source: f.item.Source, SourceURLHash: SourceURLHashes(f.item.URL)[0], TitleHash: NormalizeTitleHash(f.item.Title)}
	f.existingDraft(own, `["`+f.item.SourceID+`"]`)
	if err := f.pipeline().processItem(context.Background(), f.item); err != nil {
		t.Fatal(err)
	}
	if got := f.client.paid.Load(); got == 0 {
		t.Fatal("candidate was discarded as a duplicate of its own draft: its resume never ran")
	}
	if cp, _ := db.GetProcessingCheckpoint(f.item.SourceID); cp != nil {
		t.Fatalf("resume did not complete: %+v", cp)
	}
}

// Mode 5: the duplicate check cannot read the index.
func TestResumedCandidateRetainedWhenDuplicateCheckFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	f := newResumeFixture(t, db)
	f.checkpoint()
	conn, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Exec(`ALTER TABLE content_index RENAME TO content_index_unavailable`); err != nil {
		t.Fatal(err)
	}
	if err := f.pipeline().processItem(context.Background(), f.item); err == nil {
		t.Fatal("unreadable duplicate index did not defer the candidate")
	}
	if f.draftCount() != 0 || f.client.paid.Load() != 0 {
		t.Fatalf("work happened despite the failed duplicate check: drafts=%d paid=%d", f.draftCount(), f.client.paid.Load())
	}
	if cp, _ := db.GetProcessingCheckpoint(f.item.SourceID); cp == nil {
		t.Fatal("candidate lost on a storage error")
	}
	if seen, _ := db.HasSeen(f.item.SourceID); seen {
		t.Fatal("candidate consumed on a storage error")
	}
}

// Mode 6: nothing matches, so the resume does what it always did.
func TestResumedCandidateWithoutDuplicateFinishesAsBefore(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	f := newResumeFixture(t, db)
	f.checkpoint()
	if err := f.pipeline().processItem(context.Background(), f.item); err != nil {
		t.Fatal(err)
	}
	if f.draftCount() != 1 {
		t.Fatalf("want exactly the resumed brief, got %d drafts", f.draftCount())
	}
	if got := f.client.paid.Load(); got != 1 { // the grounding check only
		t.Fatalf("paid calls = %d, want the single grounding check", got)
	}
	if seen, _ := db.HasSeenRevision(f.item.SourceID, f.item.ContentRevision()); !seen {
		t.Fatal("resumed brief not recorded")
	}
}
