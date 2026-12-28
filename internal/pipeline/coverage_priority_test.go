package pipeline

// Incident expectations written before the scheduling repair. These fixtures
// use real SQLite, Runner delivery, and ONE Process admission. A target visit
// means its normal recovery marker/deadline is durable, not a model call or
// a guessed interpretation of a resume log.
import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

type coveragePrioritySource struct{ item scraper.RawItem }

func (s coveragePrioritySource) Name() string { return s.item.Source }
func (s coveragePrioritySource) Poll(context.Context, time.Time) ([]scraper.RawItem, error) {
	return []scraper.RawItem{s.item}, nil
}

func TestCoveragePriorityNativeQueueVisitsBeforeUnrelatedPrefetch(t *testing.T) {
	base, client, checks := newReadinessPipeline(t)
	gate := paidadmission.New()
	gate.Release()
	p := New(Config{DB: base.db, LLMClient: client, QualityThreshold: 1, MaxGroundingAttempts: 2, Logger: quietLogger(), PaidAdmission: gate})
	targets := []scraper.RawItem{recoveryItem(), recoveryItem()}
	targets[0].SourceID, targets[0].Source, targets[0].Title = "nvd:CVE-2026-160584", "nvd", "CVE-2026-160584 Windows notice"
	targets[1].SourceID, targets[1].Source, targets[1].Title = "oss-security:fixture-advisory", "oss-security", "CVE-2026-159183 Windows notice"
	for i := range targets {
		targets[i].Revision = targets[i].ContentRevision()
		recoverySeed(t, p, targets[i], 1)
		for _, source := range []string{"corroborating-a", "corroborating-b"} {
			if err := p.db.MarkSeenRevision(fmt.Sprintf("%s:%d", source, i), source, targets[i].Title, "r"); err != nil {
				t.Fatal(err)
			}
		}
	}
	path, _ := p.db.PublicationJournalPath()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tx, err := raw.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	old := time.Now().UTC().Add(-10 * time.Hour)
	for i := 1; i <= 4155; i++ {
		item := recoveryItem()
		item.SourceID, item.Title = fmt.Sprintf("held:%04d", i), "Editorial hold"
		item.Revision = item.ContentRevision()
		if i == 2590 {
			item = targets[0]
		}
		if i == 3552 {
			item = targets[1]
		}
		payload, _ := json.Marshal(item)
		queued, delivered := old.Add(time.Duration(i)*time.Microsecond).Format(time.RFC3339Nano), old.Add(time.Duration(i)*time.Millisecond).Format(time.RFC3339Nano)
		if _, err = tx.Exec(`INSERT INTO ingestion_candidates(source_id,revision,source,payload,payload_bytes,queued_at,delivered_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(source_id,revision) DO UPDATE SET queued_at=excluded.queued_at,delivered_at=excluded.delivered_at`, item.SourceID, item.Revision, item.Source, string(payload), len(payload), queued, delivered); err != nil {
			t.Fatal(err)
		}
		if i == 2590 || i == 3552 {
			continue
		}
		state := processingCandidate{Item: item, ReviewHold: true, PolicyKey: p.processingPolicyKey(), EvidenceKey: p.processingKey(item), PinnedInput: item.EvidenceRevision()}
		body, _ := yaml.Marshal(state)
		if _, err = tx.Exec(`INSERT INTO processing_checkpoints(source_id,input_key,payload,retry_at) VALUES(?,?,?,?)`, item.SourceID, p.processingInputKey(item), string(body), time.Time{}.Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	monitor := NewUnbriefedCVEMonitor(p.db, config.UnbriefedCVEConfig{}, quietLogger())
	cases, err := monitor.Qualifying(context.Background(), time.Now())
	if err != nil || len(cases) != 2 {
		t.Fatalf("independent qualification: cases=%d err=%v", len(cases), err)
	}
	priorities, err := monitor.IngestionPriorities(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// This fresh observation precedes durable queue work in the old Runner.
	// Its prefetch closes admission. The targets must already have been visited.
	unrelated := batchItem("unrelated-prefetch")
	runner := scraper.NewRunner(p.db, quietLogger(), time.Hour)
	runner.RegisterWithInterval(coveragePrioritySource{unrelated}, time.Hour)
	items, err := runner.PollAllWithPriority(context.Background(), priorities)
	if err != nil {
		t.Fatal(err)
	}
	var closed, markersBeforePrefetch atomic.Bool
	client.onBatch = func(context.Context, []llm.Request) {
		valid := true
		for _, item := range targets {
			cp, err := p.db.GetProcessingCheckpoint(item.SourceID)
			var state processingCandidate
			valid = valid && err == nil && cp != nil
			if cp == nil {
				continue
			}
			valid = valid && yaml.Unmarshal([]byte(cp.Payload), &state) == nil && state.GroundingContractRecovery != nil && cp.RetryAt.After(time.Now())
		}
		markersBeforePrefetch.Store(valid)
		closed.Store(true)
		gate.Hold()
	}
	err = p.ProcessWithPriority(context.Background(), items, priorities)
	if !errors.Is(err, paidadmission.ErrDeferred) || !closed.Load() {
		t.Fatalf("later admission closure not reached: %v", err)
	}
	for _, item := range targets {
		cp, state, _ := pendingCheckpoint(t, p.db, item.SourceID)
		if cp.RetryAt.IsZero() || state.GroundingContractRecovery == nil {
			t.Errorf("qualified deep target was not visited normally: %s retry=%s marker=%v", item.SourceID, cp.RetryAt, state.GroundingContractRecovery != nil)
		}
		if state.GroundingAttemptCount != 1 || state.GroundingFailure == nil || state.GroundingFailure.Kind != "omission_evidence_contract" || admissionGroundingCount(t, p.db, item.SourceID) != 1 {
			t.Errorf("target candidate/attempt identity changed: %s", item.SourceID)
		}
		if got := state.Item.ContentRevision(); got != item.ContentRevision() {
			t.Errorf("priority injected source evidence: %s", item.SourceID)
		}
	}
	if !markersBeforePrefetch.Load() || *checks != 0 || client.cache.live != 0 {
		t.Errorf("unrelated prefetch preceded target visits or target inference occurred: markers=%v checks=%d live=%d", markersBeforePrefetch.Load(), *checks, client.cache.live)
	}
	t.Logf("4155 held candidates; target ranks 2590/3552; qualified=%d priorities=%d admission=%d; target markers before unrelated prefetch=%v", len(cases), len(priorities), len(items), markersBeforePrefetch.Load())
}

func TestCoveragePrioritiesUseCompleteCurrentCasesAndCanonicalDrafts(t *testing.T) {
	f := newUnbriefedFixture(t)
	const cve = "CVE-2099-81234"
	for i := 0; i < 12; i++ {
		f.queue(fmt.Sprintf("primary:%02d", i), "primary", cve)
	}
	for _, source := range []string{"source-b", "source-c"} {
		f.queue(source+":item", source, cve)
	}
	now := f.at(7)
	m := f.monitor()
	priorities, err := m.IngestionPriorities(context.Background(), now)
	if err != nil || len(priorities) != 14 {
		t.Fatalf("complete cases were truncated: %d %v", len(priorities), err)
	}
	for _, status := range []string{storage.StatusPending, storage.StatusApproved} {
		f.draft("canonical-"+status, status, cve)
		priorities, err = m.IngestionPriorities(context.Background(), now)
		if err != nil || len(priorities) != 0 {
			t.Fatalf("canonical %s acquired intake urgency: %v %v", status, priorities, err)
		}
	}
	// A body mention without the existing subject contract must not gain urgency.
	other := newUnbriefedFixture(t)
	for i := 0; i < 3; i++ {
		other.queueItem(scraper.RawItem{SourceID: fmt.Sprint(i), Source: fmt.Sprint(i), Title: "Unrelated story", Content: strings.Repeat("details ", 20) + cve})
	}
	if got, err := other.monitor().IngestionPriorities(context.Background(), other.at(7)); err != nil || len(got) != 0 {
		t.Fatalf("non-subject CVE gained urgency: %v %v", got, err)
	}
}

// Added before the prefix-boundary repair: inserting a prefetch boundary must
// not let a genuine overlapping successor buy a second pending check.
func TestCoveragePriorityPrefixPreservesPendingOverlapOwnership(t *testing.T) {
	for _, axis := range []string{"url", "cve", "independent"} {
		t.Run(axis, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			var requested []string
			client := referenceTestLLM{respond: func(ctx context.Context, _ string, _ string, _ *llm.Schema, _ any) error {
				requested = append(requested, llm.CallMetadataFromContext(ctx).SourceID)
				return &llm.PendingBatchError{Keys: []string{"existing-paid-owner"}}
			}}
			p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
			items := []scraper.RawItem{structuredWaveCandidate(t, p, "urgent", "Harbor"), structuredWaveCandidate(t, p, "ordinary", "Quartz")}
			for i := range items {
				items[i].URL = fmt.Sprintf("https://vendor.example/advisory/%d", i)
				items[i].Title += fmt.Sprintf(" CVE-2099-%04d", 8101+i)
				if i == 1 && axis == "url" {
					items[i].URL = items[0].URL + "?utm_source=syndication"
				}
				if i == 1 && axis == "cve" {
					items[i].Title += " CVE-2099-8101"
				}
				cp, state, _ := pendingCheckpoint(t, db, items[i].SourceID)
				state.Item = items[i]
				state.EvidenceKey = p.processingKey(items[i])
				state.PinnedInput = items[i].EvidenceRevision()
				if err := p.saveCandidate(p.processingInputKey(items[i]), state, cp.RetryAt); err != nil {
					t.Fatal(err)
				}
				payload, _ := json.Marshal(items[i])
				if err := db.CommitIngestion("fixture", time.Time{}, []storage.IngestionCandidate{{SourceID: items[i].SourceID, Source: items[i].Source, Revision: items[i].ContentRevision(), Payload: string(payload)}}); err != nil {
					t.Fatal(err)
				}
			}
			priorities := []storage.IngestionIdentity{items[0].IngestionIdentity()}
			runner := scraper.NewRunner(db, quietLogger(), time.Hour)
			admitted, err := runner.PollAllWithPriority(context.Background(), priorities)
			if err != nil {
				t.Fatal(err)
			}
			ctx, _ := llm.WithStructuredBatch(context.Background())
			if err := p.ProcessWithPriority(ctx, admitted, priorities); err != nil {
				t.Fatal(err)
			}
			want := 1
			if axis == "independent" {
				want = 2
			}
			if len(requested) != want || requested[0] != "urgent" {
				t.Fatalf("priority boundary lost exact overlap owner: axis=%s requests=%v want%d", axis, requested, want)
			}
		})
	}
}
