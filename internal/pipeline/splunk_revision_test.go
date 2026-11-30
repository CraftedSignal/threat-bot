package pipeline

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// Splunk source IDs include the commit SHA. A new SHA for an existing path
// must use the existing source-revision policy before any batch or live call.
func TestSplunkNewCommitForIndexedPathIsHeldWithoutModelWork(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	oldID := "splunk-escu:12345678:detections/endpoint/example.yml"
	newID := "splunk-escu:abcdef12:detections/endpoint/example.yml"
	if err := db.CreateDraft(&storage.Draft{ID: "canonical", Status: storage.StatusApproved, Source: "splunk-escu", BriefYAML: recoveryBase + recoveryNarrative, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.IndexContent(&storage.ContentIndexEntry{DraftID: "canonical", SourceID: oldID, Source: "splunk-escu", ContentHash: NormalizeContentHash("rule", "old evidence"), CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkSeenRevision(oldID, "splunk-escu", "rule", "old"); err != nil {
		t.Fatal(err)
	}
	calls := 0
	p := New(Config{DB: db, LLMClient: paidWorkPrefetcher{paidWorkLLM{t: t, calls: &calls}}, QualityThreshold: 1, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	item := scraper.RawItem{SourceID: newID, Source: "splunk-escu", Title: "rule", Content: strings.Repeat("new detection evidence ", 10)}
	plan := p.planPrefetch(context.Background(), []scraper.RawItem{item})
	if len(plan.candidates) != 0 || len(plan.qualityRequests) != 0 || len(plan.extractionRequests) != 0 {
		t.Fatal("source revision was scheduled for paid prefetch")
	}
	if err := p.Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("source revision incurred %d model calls", calls)
	}
	if _, held, err := db.PipelineQuarantineReason(newID); err != nil || !held {
		t.Fatalf("changed evidence was not retained for review: held=%v err=%v", held, err)
	}
	if seen, err := db.HasSeen(newID); err != nil || seen {
		t.Fatalf("held source was consumed: seen=%v err=%v", seen, err)
	}
}

func TestSplunkExistingCandidateKeepsPaidAssemblyWithoutRetry(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	oldID := "splunk-escu:12345678:detections/endpoint/example.yml"
	newID := "splunk-escu:abcdef12:detections/endpoint/example.yml"
	if err := db.CreateDraft(&storage.Draft{ID: "canonical", Status: storage.StatusApproved, Source: "splunk-escu", BriefYAML: recoveryBase + recoveryNarrative, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.IndexContent(&storage.ContentIndexEntry{DraftID: "canonical", SourceID: oldID, Source: "splunk-escu", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkSeenRevision(oldID, "splunk-escu", "rule", "old"); err != nil {
		t.Fatal(err)
	}
	calls := 0
	p := New(Config{DB: db, LLMClient: paidWorkPrefetcher{paidWorkLLM{t: t, calls: &calls}}, QualityThreshold: 1, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	item := scraper.RawItem{SourceID: newID, Source: "splunk-escu", Title: "rule", Content: strings.Repeat("new detection evidence ", 10)}
	state := processingCandidate{Item: item, BriefYAML: validWindowsPathBriefYAML}
	key := p.processingInputKey(item)
	if err := p.saveCandidate(key, state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("saved candidate bought %d more model calls", calls)
	}
	cp, err := db.GetProcessingCheckpoint(newID)
	if err != nil || cp == nil {
		t.Fatalf("missing saved candidate: %v", err)
	}
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		t.Fatal(err)
	}
	if !state.ReviewHold || state.RebuildDraftID != "canonical" || state.BriefYAML != validWindowsPathBriefYAML {
		t.Fatal("saved candidate or its review target was lost")
	}
}

func TestSplunkRevisionMatchRequiresExactPathSeenAndLiveDraft(t *testing.T) {
	for _, tc := range []struct {
		name, previousID, incomingID, source, status string
		seen, want                                   bool
	}{
		{"same path", "splunk-escu:12345678:detections/endpoint/example.yml", "splunk-escu:abcdef12:detections/endpoint/example.yml", "splunk-escu", storage.StatusApproved, true, true},
		{"different path", "splunk-escu:12345678:detections/endpoint/example.yml", "splunk-escu:abcdef12:detections/cloud/example.yml", "splunk-escu", storage.StatusApproved, true, false},
		{"literal underscore", "splunk-escu:12345678:detections/endpoint/example_1.yml", "splunk-escu:abcdef12:detections/endpoint/exampleX1.yml", "splunk-escu", storage.StatusApproved, true, false},
		{"unseen baseline", "splunk-escu:12345678:detections/endpoint/example.yml", "splunk-escu:abcdef12:detections/endpoint/example.yml", "splunk-escu", storage.StatusApproved, false, false},
		{"rejected draft", "splunk-escu:12345678:detections/endpoint/example.yml", "splunk-escu:abcdef12:detections/endpoint/example.yml", "splunk-escu", storage.StatusRejected, true, false},
		{"invalid sha", "splunk-escu:12345678:detections/endpoint/example.yml", "splunk-escu:notasha!:detections/endpoint/example.yml", "splunk-escu", storage.StatusApproved, true, false},
		{"different source", "splunk-escu:12345678:detections/endpoint/example.yml", "splunk-escu:abcdef12:detections/endpoint/example.yml", "elsewhere", storage.StatusApproved, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			if err := db.CreateDraft(&storage.Draft{ID: "canonical", Status: tc.status, Source: "splunk-escu", BriefYAML: recoveryBase + recoveryNarrative, CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			if err := db.IndexContent(&storage.ContentIndexEntry{DraftID: "canonical", SourceID: tc.previousID, Source: "splunk-escu", CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			if tc.seen {
				if err := db.MarkSeenRevision(tc.previousID, "splunk-escu", "rule", "old"); err != nil {
					t.Fatal(err)
				}
			}
			p := New(Config{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
			_, got := p.sourceRevisionTarget(scraper.RawItem{SourceID: tc.incomingID, Source: tc.source, Content: "new evidence"})
			if got != tc.want {
				t.Fatalf("revision match=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestSplunkPriorCanonicalFoundWhenCurrentIndexIsUnusable(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	oldID := "splunk-escu:12345678:detections/endpoint/example.yml"
	newID := "splunk-escu:abcdef12:detections/endpoint/example.yml"
	if err := db.CreateDraft(&storage.Draft{ID: "canonical", Status: storage.StatusApproved, Source: "splunk-escu", BriefYAML: recoveryBase + recoveryNarrative, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	for _, entry := range []storage.ContentIndexEntry{{DraftID: "canonical", SourceID: oldID, Source: "splunk-escu", CreatedAt: time.Now()}, {SourceID: newID, Source: "splunk-escu", CreatedAt: time.Now()}} {
		if err := db.IndexContent(&entry); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{oldID, newID} {
		if err := db.MarkSeenRevision(id, "splunk-escu", "rule", "old"); err != nil {
			t.Fatal(err)
		}
	}
	p := New(Config{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	target, ok := p.sourceRevisionTarget(scraper.RawItem{SourceID: newID, Source: "splunk-escu", Content: "new evidence"})
	if !ok || target.DraftID != "canonical" {
		t.Fatalf("prior canonical not selected: target=%+v matched=%v", target, ok)
	}
}

func TestSplunkStaleCandidateRetainedWithoutRepurchasing(t *testing.T) {
	for _, kind := range []string{"policy", "input"} {
		t.Run(kind, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			oldID, newID := "splunk-escu:12345678:detections/endpoint/example.yml", "splunk-escu:abcdef12:detections/endpoint/example.yml"
			if err := db.CreateDraft(&storage.Draft{ID: "canonical", Status: storage.StatusApproved, Source: "splunk-escu", BriefYAML: recoveryBase + recoveryNarrative, CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			if err := db.IndexContent(&storage.ContentIndexEntry{DraftID: "canonical", SourceID: oldID, Source: "splunk-escu", CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			if err := db.MarkSeenRevision(oldID, "splunk-escu", "rule", "old"); err != nil {
				t.Fatal(err)
			}
			calls := 0
			p := New(Config{DB: db, LLMClient: paidWorkPrefetcher{paidWorkLLM{t: t, calls: &calls}}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
			item := scraper.RawItem{SourceID: newID, Source: "splunk-escu", Title: "rule", Content: strings.Repeat("original evidence ", 10)}
			if err := p.saveCandidate(p.processingInputKey(item), processingCandidate{Item: item, BriefYAML: validWindowsPathBriefYAML}, time.Time{}); err != nil {
				t.Fatal(err)
			}
			cp, err := db.GetProcessingCheckpoint(newID)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "policy" {
				cp.Payload = strings.Replace(cp.Payload, p.processingPolicyKey(), "previous-policy", 1)
				if err := db.PutProcessingCheckpoint(*cp); err != nil {
					t.Fatal(err)
				}
			} else {
				item.Content += " changed input"
			}
			if err := p.processItem(context.Background(), item); err != nil {
				t.Fatal(err)
			}
			if calls != 0 {
				t.Fatalf("stale candidate triggered %d model calls", calls)
			}
			cp, err = db.GetProcessingCheckpoint(newID)
			if err != nil || cp == nil {
				t.Fatalf("candidate disappeared: %v", err)
			}
			var saved processingCandidate
			if err := yaml.Unmarshal([]byte(cp.Payload), &saved); err != nil {
				t.Fatal(err)
			}
			var previous processingCandidate
			if err := yaml.Unmarshal([]byte(saved.PreviousReviewCheckpoint), &previous); err != nil {
				t.Fatal(err)
			}
			if previous.BriefYAML != validWindowsPathBriefYAML || !saved.ReviewHold {
				t.Fatal("previously paid candidate was not retained for review")
			}
		})
	}
}

func TestSplunkReviewHoldRepairsMissingQuarantineAfterFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	control, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	oldID, newID := "splunk-escu:12345678:detections/endpoint/example.yml", "splunk-escu:abcdef12:detections/endpoint/example.yml"
	if err := db.CreateDraft(&storage.Draft{ID: "canonical", Status: storage.StatusApproved, Source: "splunk-escu", BriefYAML: recoveryBase + recoveryNarrative, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.IndexContent(&storage.ContentIndexEntry{DraftID: "canonical", SourceID: oldID, Source: "splunk-escu", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkSeenRevision(oldID, "splunk-escu", "rule", "old"); err != nil {
		t.Fatal(err)
	}
	calls := 0
	p := New(Config{DB: db, LLMClient: paidWorkPrefetcher{paidWorkLLM{t: t, calls: &calls}}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	item := scraper.RawItem{SourceID: newID, Source: "splunk-escu", Title: "rule", Content: strings.Repeat("detection evidence ", 10)}
	if err := p.saveCandidate(p.processingInputKey(item), processingCandidate{Item: item, BriefYAML: validWindowsPathBriefYAML}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := control.Exec(`CREATE TRIGGER reject_review BEFORE INSERT ON pipeline_quarantine BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	if err := p.processItem(context.Background(), item); err == nil {
		t.Fatal("injected review write failure was ignored")
	}
	if _, err := control.Exec(`DROP TRIGGER reject_review`); err != nil {
		t.Fatal(err)
	}
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	if _, held, err := db.PipelineQuarantineReason(newID); err != nil || !held {
		t.Fatalf("review visibility not repaired: held=%v err=%v", held, err)
	}
	if calls != 0 {
		t.Fatalf("repair purchased %d model calls", calls)
	}
}

func TestSplunkSuccessiveRevisionsKeepEvidenceAndShowLatest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	control, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	oldID, newID := "splunk-escu:12345678:detections/endpoint/example.yml", "splunk-escu:abcdef12:detections/endpoint/example.yml"
	if err := db.CreateDraft(&storage.Draft{ID: "canonical", Status: storage.StatusApproved, Source: "splunk-escu", BriefYAML: recoveryBase + recoveryNarrative, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.IndexContent(&storage.ContentIndexEntry{DraftID: "canonical", SourceID: oldID, Source: "splunk-escu", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkSeenRevision(oldID, "splunk-escu", "rule", "old"); err != nil {
		t.Fatal(err)
	}
	calls := 0
	p := New(Config{DB: db, LLMClient: paidWorkPrefetcher{paidWorkLLM{t: t, calls: &calls}}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	item := scraper.RawItem{SourceID: newID, Source: "splunk-escu", Title: "rule", Content: strings.Repeat("first evidence ", 10)}
	if err := p.saveCandidate(p.processingInputKey(item), processingCandidate{Item: item, BriefYAML: validWindowsPathBriefYAML}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", " second evidence", " third evidence"} {
		item.Content += suffix
		if err := p.processItem(context.Background(), item); err != nil {
			t.Fatal(err)
		}
	}
	cp, err := db.GetProcessingCheckpoint(newID)
	if err != nil || cp == nil {
		t.Fatalf("missing review checkpoint: %v", err)
	}
	var saved processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &saved); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(saved.PreviousReviewCheckpoint, "first evidence") || len(saved.SupersededReviewInputs) != 1 || !strings.Contains(saved.SupersededReviewInputs[0].Content, "second evidence") || !strings.Contains(saved.Item.Content, "third evidence") {
		t.Fatal("a source revision was lost")
	}
	var raw string
	if err := control.QueryRow(`SELECT raw_output FROM pipeline_quarantine WHERE source_id=?`, newID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, "third evidence") {
		t.Fatal("review queue does not show the latest evidence")
	}
	item.Content = strings.Repeat("first evidence ", 10)
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	if err := control.QueryRow(`SELECT raw_output FROM pipeline_quarantine WHERE source_id=?`, newID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var visible processingCandidate
	if err := yaml.Unmarshal([]byte(raw), &visible); err != nil {
		t.Fatal(err)
	}
	if visible.Item.Content != item.Content {
		t.Fatal("review queue did not return to current evidence after a revision cycle")
	}
	if calls != 0 {
		t.Fatalf("revisions purchased %d model calls", calls)
	}
}

func TestSplunkIndexFailureDefersBeforeAnyPaidWork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	control, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	if _, err := control.Exec(`DROP TABLE content_index`); err != nil {
		t.Fatal(err)
	}
	calls := 0
	p := New(Config{DB: db, LLMClient: paidWorkPrefetcher{paidWorkLLM{t: t, calls: &calls}}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	item := scraper.RawItem{SourceID: "splunk-escu:abcdef12:detections/endpoint/example.yml", Source: "splunk-escu", Title: "rule", Content: strings.Repeat("detection evidence ", 10)}
	plan := p.planPrefetch(context.Background(), []scraper.RawItem{item})
	if len(plan.qualityRequests) != 0 || len(plan.extractionRequests) != 0 || len(plan.candidates) != 0 {
		t.Fatal("lookup failure scheduled paid prefetch")
	}
	if err := p.processItem(context.Background(), item); err == nil {
		t.Fatal("lookup failure did not defer processing")
	}
	if calls != 0 {
		t.Fatalf("lookup failure purchased %d model calls", calls)
	}
}

func TestSplunkOwnIDRevisionCheckpointDoesNotReground(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	id := "splunk-escu:abcdef12:detections/endpoint/example.yml"
	if err := db.CreateDraft(&storage.Draft{ID: "canonical", Status: storage.StatusApproved, Source: "splunk-escu", BriefYAML: recoveryBase + recoveryNarrative, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.IndexContent(&storage.ContentIndexEntry{DraftID: "canonical", SourceID: id, Source: "splunk-escu", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkSeenRevision(id, "splunk-escu", "rule", "old"); err != nil {
		t.Fatal(err)
	}
	calls := 0
	p := New(Config{DB: db, LLMClient: paidWorkPrefetcher{paidWorkLLM{t: t, calls: &calls}}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	item := scraper.RawItem{SourceID: id, Source: "splunk-escu", Title: "rule", Content: strings.Repeat("new evidence ", 10)}
	if err := p.saveCandidate(p.processingInputKey(item), processingCandidate{Item: item, BriefYAML: validWindowsPathBriefYAML}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	if _, held, err := db.PipelineQuarantineReason(id); err != nil || !held {
		t.Fatalf("own-ID revision was not held: %v", err)
	}
	if calls != 0 {
		t.Fatalf("own-ID revision purchased %d model calls", calls)
	}
}
