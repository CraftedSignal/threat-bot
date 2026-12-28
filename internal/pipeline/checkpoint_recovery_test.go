package pipeline

// These incident fixtures predate the repair. They drive real processing,
// scratch SQLite and a scripted HTTP checker; no production payloads are used.
import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

func recoverySeed(t *testing.T, p *Pipeline, item scraper.RawItem, attempts int) storage.ProcessingCheckpoint {
	t.Helper()
	item.Revision = item.ContentRevision()
	payload, _ := json.Marshal(item)
	if err := p.db.CommitIngestion(item.Source, time.Time{}, []storage.IngestionCandidate{{SourceID: item.SourceID, Source: item.Source, Revision: item.Revision, Payload: string(payload)}}); err != nil {
		t.Fatal(err)
	}
	s := processingCandidate{Item: item, Extraction: &ExtractionResult{AffectedProducts: []string{"Windows"}}, BriefYAML: strings.Replace(validWindowsPathBriefYAML, "rules:\n", "affected_products: [Windows]\nrules:\n", 1), PolicyKey: p.processingPolicyKey(), EvidenceKey: p.processingKey(item), PinnedInput: item.EvidenceRevision(), GroundingAttemptCount: attempts}
	for range attempts {
		if _, err := p.db.RecordGroundingAttempt(item.SourceID); err != nil {
			t.Fatal(err)
		}
	}
	s.GroundingFailure = &processingGroundingFailure{Kind: "omission_evidence_contract", RequestDigest: strings.Repeat("a", 64), Detail: "unusable checker metadata"}
	s.GroundingFailure.EvidenceDigest = p.groundingFailureEvidenceDigest(s)
	s.GroundingFailure.ContextDigest = p.groundingFailureContextDigest(s)
	if err := p.saveCandidate(p.processingInputKey(item), s, time.Time{}); err != nil {
		t.Fatal(err)
	}
	cp, err := p.db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatal(err)
	}
	return *cp
}
func recoveryItem() scraper.RawItem {
	return scraper.RawItem{SourceID: "fixture:contract", Source: "research", Title: "Windows security notice", Content: strings.Repeat("Windows requires low privileges. ", 20), Enriched: true}
}
func recoveryExpire(t *testing.T, d *storage.DB, id string) {
	t.Helper()
	cp, err := d.GetProcessingCheckpoint(id)
	if err != nil || cp == nil {
		t.Fatal("missing candidate", err)
	}
	cp.RetryAt = time.Now().Add(-time.Second)
	if err := d.PutProcessingCheckpoint(*cp); err != nil {
		t.Fatal(err)
	}
}

func TestContractRecoveryBoundedHTTPAndFreshReviewCache(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recovery.db")
	d, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	primary, review, correction := 0, 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/primary":
			primary++
		case "/review":
			review++
		default:
			correction++
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/correction" {
			fmt.Fprint(w, `{"evidence":[]}`)
		} else {
			fmt.Fprint(w, `{"issues":[{"kind":"material_omission","field":"content","subject":"Windows","source_quote":"invented fix","reason":"Missing fixed release."}]}`)
		}
	}))
	defer server.Close()
	adapter := func(role string) referenceTestLLM {
		return referenceTestLLM{respond: func(ctx context.Context, _, system string, _ *llm.Schema, out any) error {
			endpoint := role
			if system == materialOmissionEvidenceSystem {
				endpoint = "correction"
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/"+endpoint, nil)
			resp, err := server.Client().Do(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			return json.NewDecoder(resp.Body).Decode(out)
		}}
	}
	cfg := Config{DB: d, LLMClient: adapter("primary"), GroundingReviewLLMClient: llm.NewCachedClient(adapter("review"), "fixture-review", d), Logger: quietLogger(), RetryBackoff: -time.Second, MaxGroundingAttempts: 3}
	p := New(cfg)
	item := recoveryItem()
	recoverySeed(t, p, item, 1)
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	cp, _ := d.GetProcessingCheckpoint(item.SourceID)
	if cp == nil || !cp.RetryAt.After(time.Now()) || primary+review != 0 {
		t.Fatalf("legacy hold must acquire positive deadline without inference: cp=%+v primary=%d review=%d", cp, primary, review)
	}
	for range 6 {
		if err := New(cfg).processItem(context.Background(), item); err != nil {
			t.Fatal(err)
		}
	}
	if primary+review != 0 {
		t.Fatal("same-run/redelivery spent before deadline")
	}
	for round := 2; round <= 3; round++ {
		recoveryExpire(t, d, item.SourceID)
		err := New(cfg).processItem(context.Background(), item)
		var contract *omissionEvidenceContractError
		if !errors.As(err, &contract) {
			t.Fatalf("round%d expected contract failure: %v", round, err)
		}
		cp, _ = d.GetProcessingCheckpoint(item.SourceID)
		if cp == nil || !cp.RetryAt.After(time.Now()) {
			t.Fatal("round lacks positive backoff")
		}
		if primary != round-1 || review != round-1 {
			t.Fatalf("round reused bad primary/review answer: primary=%d review=%d round=%d", primary, review, round)
		}
		before := primary + review
		for range 3 {
			_ = New(cfg).processItem(context.Background(), item)
		}
		if primary+review != before {
			t.Fatal("new release/rotation reset paid budget")
		}
	}
	recoveryExpire(t, d, item.SourceID)
	if err := New(cfg).processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	cp, _ = d.GetProcessingCheckpoint(item.SourceID)
	if cp != nil {
		t.Fatal("exhaustion remains an active checkpoint")
	}
	if seen, _ := d.HasSeenRevision(item.SourceID, item.ContentRevision()); !seen {
		t.Fatal("terminal source revision not completed")
	}
	raw, _ := sql.Open("sqlite", path)
	defer raw.Close()
	var n int
	var disposition, payload string
	if err := raw.QueryRow(`SELECT COUNT(*),disposition,payload FROM source_reviews WHERE source_id=?`, item.SourceID).Scan(&n, &disposition, &payload); err != nil || n != 1 || disposition != "open_technical" {
		t.Fatalf("missing actionable archive n=%d disposition=%s err=%v", n, disposition, err)
	}
	if !strings.Contains(payload, "briefyaml") || correction == 0 {
		t.Fatal("private candidate or corrective evidence path lost")
	}
	if q, _ := d.NextIngestionCandidates(10); len(q) != 0 {
		t.Fatal("completed source keeps rotating")
	}
	if _, quarantined, _ := d.PipelineQuarantineReason(item.SourceID); quarantined {
		t.Fatal("new archive stole quarantine ownership")
	}
	if evidence := t.TempDir(); evidence != "" {
		t.Logf("HTTP trace primary=%d review=%d corrections=%d disposition=%s", primary, review, correction, disposition)
	}
}

func TestContractTerminalTransactionFailurePreservesCheckpoint(t *testing.T) {
	for _, table := range []string{"source_reviews", "processing_history", "seen_items"} {
		t.Run(table, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "atomic.db")
			d, err := storage.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			p := New(Config{DB: d, Logger: quietLogger(), MaxGroundingAttempts: 1, RetryBackoff: time.Minute})
			item := recoveryItem()
			original := recoverySeed(t, p, item, 1)
			_ = p.processItem(context.Background(), item)
			recoveryExpire(t, d, item.SourceID)
			raw, _ := sql.Open("sqlite", path)
			defer raw.Close()
			if _, err := raw.Exec(`CREATE TRIGGER fail_terminal BEFORE INSERT ON ` + table + ` BEGIN SELECT RAISE(ABORT,'injected terminal failure'); END`); err != nil {
				t.Fatal(err)
			}
			if err := p.processItem(context.Background(), item); err == nil {
				t.Fatal("terminal transaction failure swallowed")
			}
			if seen, _ := d.HasSeen(item.SourceID); seen {
				t.Fatal("failed archive consumed source")
			}
			cp, _ := d.GetProcessingCheckpoint(item.SourceID)
			if cp == nil {
				t.Fatal("failed archive lost work")
			}
			var state processingCandidate
			if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil || state.BriefYAML == "" {
				t.Fatal("candidate lost", err)
			}
			_ = original
			var n int
			if err := raw.QueryRow(`SELECT COUNT(*) FROM source_reviews`).Scan(&n); err != nil || n != 0 {
				t.Fatal("partial terminal archive", n, err)
			}
		})
	}
}

func TestLegacyUnsupportedCompletesOnlyCurrentTypedRevision(t *testing.T) {
	for _, variant := range []string{"valid", "pending", "bad-digest", "review-hold", "missing-extraction"} {
		t.Run(variant, func(t *testing.T) {
			d := mustOpenTestDB(t)
			defer d.Close()
			client := &claimRetryLLM{}
			p := New(Config{DB: d, LLMClient: client, Logger: quietLogger(), QualityThreshold: 1})
			item := claimRetryItem()
			item.Revision = item.ContentRevision()
			var ex ExtractionResult
			_ = client.GenerateJSON(context.Background(), "", "", &ex)
			client.extractions = 0
			digest, _ := p.discoveryClaimRequestDigest(item, &ex)
			s := processingCandidate{Stage: discoveryClaimStage, Item: item, Extraction: &ex, ClaimAssessment: &processingClaimAssessment{RequestDigest: digest, Outcome: "unsupported", Attempts: 1}, PolicyKey: p.processingPolicyKey(), EvidenceKey: p.processingKey(item), Issues: []string{"synthetic negative claim"}}
			switch variant {
			case "pending":
				s.ClaimAssessment.BatchPending = true
			case "bad-digest":
				s.ClaimAssessment.RequestDigest = "not-a-request"
				client.claimErr = errors.New("synthetic fresh checker unavailable")
			case "review-hold":
				s.ReviewHold = true
			case "missing-extraction":
				s.Extraction = nil
			}
			payload, _ := json.Marshal(item)
			_ = d.CommitIngestion(item.Source, time.Time{}, []storage.IngestionCandidate{{SourceID: item.SourceID, Source: item.Source, Revision: item.Revision, Payload: string(payload)}})
			if err := p.saveCandidate(p.processingInputKey(item), s, time.Time{}); err != nil {
				t.Fatal(err)
			}
			_ = p.processItem(context.Background(), item)
			seen, _ := d.HasSeenRevision(item.SourceID, item.Revision)
			if variant == "valid" {
				if !seen {
					t.Fatal("valid negative source assessment never completes")
				}
				if client.checks != 0 || client.assemblies != 0 {
					t.Fatal("completion bought more model work")
				}
				cp, _ := d.GetProcessingCheckpoint(item.SourceID)
				if cp != nil {
					t.Fatal("negative completion kept active CP")
				}
				item.Content += " A genuinely revised delivered observation."
				item.Revision = ""
				_ = p.processItem(context.Background(), item)
				if client.checks != 1 {
					t.Fatal("changed delivered source did not progress")
				}
			} else if seen {
				t.Fatalf("%s malformed/noncurrent metadata completed as negative", variant)
			}
		})
	}
}

func TestContractRecoveryPendingRestartKeepsReservedRound(t *testing.T) {
	d := mustOpenTestDB(t)
	defer d.Close()
	calls := 0
	client := referenceTestLLM{respond: func(_ context.Context, _, system string, _ *llm.Schema, out any) error {
		calls++
		if calls == 1 {
			return &llm.PendingBatchError{Keys: []string{"synthetic-owned-request"}}
		}
		if system == materialOmissionEvidenceSystem {
			return llm.DecodeStructured(`{"evidence":[]}`, out)
		}
		return llm.DecodeStructured(`{"issues":[{"kind":"material_omission","field":"content","subject":"Windows","source_quote":"invented fix","reason":"Missing fixed release."}]}`, out)
	}}
	cfg := Config{DB: d, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 3, RetryBackoff: time.Minute}
	p := New(cfg)
	item := recoveryItem()
	recoverySeed(t, p, item, 1)
	_ = p.processItem(context.Background(), item)
	recoveryExpire(t, d, item.SourceID)
	err := New(cfg).processItem(context.Background(), item)
	var pending *llm.PendingBatchError
	if !errors.As(err, &pending) {
		t.Fatalf("fresh recovery did not dispatch pending request: %v", err)
	}
	cp, _ := d.GetProcessingCheckpoint(item.SourceID)
	var s processingCandidate
	_ = yaml.Unmarshal([]byte(cp.Payload), &s)
	token := s.GroundingDeferredReservation
	if token == "" || s.GroundingAttemptCount != 2 || !strings.Contains(cp.Payload, "groundingcontractrecovery:") {
		t.Fatal("pending recovery round/namespace not persisted")
	}
	_ = New(cfg).processItem(context.Background(), item)
	cp, _ = d.GetProcessingCheckpoint(item.SourceID)
	_ = yaml.Unmarshal([]byte(cp.Payload), &s)
	if s.GroundingAttemptCount != 2 {
		t.Fatal("pending restart reserved an extra paid round")
	}
	if current, _ := d.GroundingAttemptToken(item.SourceID, 2); current != token {
		t.Fatal("durable attempt ownership changed on restart")
	}
}

func TestContractRecoveryAcceptedUsesExistingAtomicDraftOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accepted.db")
	d, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	calls := 0
	client := referenceTestLLM{respond: func(_ context.Context, _, _ string, _ *llm.Schema, out any) error {
		calls++
		return llm.DecodeStructured(`{"issues":[]}`, out)
	}}
	cfg := Config{DB: d, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 3, RetryBackoff: time.Minute}
	p := New(cfg)
	item := recoveryItem()
	recoverySeed(t, p, item, 1)
	// The accepted-path fixture must carry a valid actionable rule. Other
	// technical-failure fixtures keep the original minimal synthetic brief.
	cp, err := d.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatal(err)
	}
	var accepted processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &accepted); err != nil {
		t.Fatal(err)
	}
	accepted.Score, accepted.Confidence = 5, 5
	accepted.BriefYAML = strings.Replace(accepted.BriefYAML, "    detection:\n", "    logsource:\n      category: process_creation\n      product: windows\n    detection:\n", 1)
	accepted.GroundingFailure.EvidenceDigest = p.groundingFailureEvidenceDigest(accepted)
	accepted.GroundingFailure.ContextDigest = p.groundingFailureContextDigest(accepted)
	if err := p.saveCandidate(p.processingInputKey(accepted.Item), accepted, time.Time{}); err != nil {
		t.Fatal(err)
	}
	_ = p.processItem(context.Background(), item)
	recoveryExpire(t, d, item.SourceID)
	if err := New(cfg).processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	if seen, _ := d.HasSeenRevision(item.SourceID, item.ContentRevision()); !seen {
		t.Fatal("accepted recovery did not complete")
	}
	raw, _ := sql.Open("sqlite", path)
	defer raw.Close()
	for table, want := range map[string]int{"drafts": 1, "processing_checkpoints": 0, "source_reviews": 0, "publication_intents": 0} {
		var n int
		if err := raw.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil || n != want {
			t.Fatalf("atomic completion %s=%d want%d: %v", table, n, want, err)
		}
	}
	_ = New(cfg).processItem(context.Background(), item)
	if calls != 1 {
		t.Fatalf("accepted recovery repeated paid work: %d", calls)
	}
}

func TestContractTerminalRejectsReplacedCheckpoint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cas.db")
	d, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	p := New(Config{DB: d, Logger: quietLogger(), MaxGroundingAttempts: 1, RetryBackoff: time.Minute})
	item := recoveryItem()
	recoverySeed(t, p, item, 1)
	_ = p.processItem(context.Background(), item)
	recoveryExpire(t, d, item.SourceID)
	raw, _ := sql.Open("sqlite", path)
	defer raw.Close()
	if _, err := raw.Exec(`CREATE TRIGGER replace_cp AFTER UPDATE ON processing_checkpoints BEGIN UPDATE processing_checkpoints SET payload=payload||char(10)||'replacement: true' WHERE source_id=NEW.source_id; END`); err != nil {
		t.Fatal(err)
	}
	if err := p.processItem(context.Background(), item); err == nil {
		t.Fatal("changed checkpoint was consumed")
	}
	if seen, _ := d.HasSeen(item.SourceID); seen {
		t.Fatal("CAS mismatch completed a replaced candidate")
	}
	cp, _ := d.GetProcessingCheckpoint(item.SourceID)
	if cp == nil || !strings.Contains(cp.Payload, "replacement: true") {
		t.Fatal("replacement lost")
	}
}

func TestSourceTechnicalReviewRemainsActionableInCoverage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "monitor.db")
	d, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	p := New(Config{DB: d, Logger: quietLogger(), MaxGroundingAttempts: 1, RetryBackoff: time.Minute})
	p.cveVerifier = nil
	item := recoveryItem()
	item.Title = "Windows CVE-2099-9003 notice"
	recoverySeed(t, p, item, 1)
	raw, _ := sql.Open("sqlite", path)
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE ingestion_candidates SET queued_at=?`, time.Now().Add(-8*time.Hour).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	_ = p.processItem(context.Background(), item)
	recoveryExpire(t, d, item.SourceID)
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"nvd", "oss-security"} {
		if err := d.MarkSeenRevision(source+":other", source, item.Title, "r1"); err != nil {
			t.Fatal(err)
		}
	}
	m := NewUnbriefedCVEMonitor(d, config.UnbriefedCVEConfig{}, quietLogger())
	cases, err := m.Qualifying(context.Background(), time.Now())
	if err != nil || len(cases) != 1 {
		t.Fatalf("terminal handoff silenced unresolved coverage: cases=%d err=%v", len(cases), err)
	}
	text := cases[0].String()
	if !strings.Contains(text, "quarantined=1") || !strings.Contains(text, "source_review_ids=") {
		t.Fatal("coverage lacks actionable exact review ID", text)
	}
	// The news monitor still respects its window; durable review list, not this
	// monitor, is the authoritative indefinite operator queue.
	if cases, err := m.Qualifying(context.Background(), time.Now().Add(40*24*time.Hour)); err != nil || len(cases) != 0 {
		t.Fatal("review changed coverage qualification window", err)
	}
}
