package pipeline

// Incident regression: an unsupported model assessment of incomplete acquired
// context is a technical review, not a factual rejection. Real SQLite, delivery,
// restart and HTTP acquisition remain in the path; inference alone is synthetic.
import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

const incompleteReviewReason = "discovery_context_incomplete"

func incompleteDiscoveryItem() scraper.RawItem {
	item := claimRetryItem()
	item.SourceID = "public-web-social-search:209900000000000001"
	item.URL = "https://x.com/synthetic/status/209900000000000001"
	item.Discovery.OriginalURL = item.URL
	item.Discovery.ContextComplete = false
	item.Discovery.DiscoveryURL = "https://search.example/?q=first"
	item.Metadata = map[string]string{"cve": "CVE-2099-9003", "reference_url_social_000": item.URL, "reference_url_social_001": item.Discovery.DiscoveryURL}
	return item
}

func deliverIncompleteReview(t *testing.T, d *storage.DB, item scraper.RawItem) scraper.RawItem {
	t.Helper()
	item.Revision = item.ContentRevision()
	raw, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CommitIngestion(item.Source, time.Time{}, []storage.IngestionCandidate{{SourceID: item.SourceID, Source: item.Source, Revision: item.Revision, Payload: string(raw)}}); err != nil {
		t.Fatal(err)
	}
	rows, err := d.NextIngestionCandidates(50)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.SourceID == item.SourceID && row.Revision == item.Revision {
			return item
		}
	}
	t.Fatal("exact revision was not delivered")
	return item
}

func queryDiscoveryItem(item scraper.RawItem, query string) scraper.RawItem {
	item.Revision = ""
	discovery := *item.Discovery
	item.Discovery = &discovery
	item.Discovery.DiscoveryURL = "https://search.example/?q=" + query
	item.Metadata = map[string]string{"cve": "CVE-2099-9003", "reference_url_social_000": item.URL, "reference_url_social_001": item.Discovery.DiscoveryURL}
	return item
}

func closeIncompleteReview(t *testing.T, d *storage.DB, r storage.SourceReview) {
	t.Helper()
	v := storage.SourceReviewDecision{ReviewID: r.ID, Decision: "source_not_actionable", Operator: "synthetic reviewer", Reason: "inspected incomplete source", OriginalSHA256: r.PayloadSHA256}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	v.ReceiptPath = filepath.Join(t.TempDir(), "decision.json")
	f, err := os.OpenFile(v.ReceiptPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err = f.Sync(); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	folder, err := os.Open(filepath.Dir(v.ReceiptPath))
	if err != nil {
		t.Fatal(err)
	}
	if err = folder.Sync(); err != nil {
		t.Fatal(err)
	}
	_ = folder.Close()
	v.ReceiptSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	if err := d.ResolveSourceReview(v); err != nil {
		t.Fatal(err)
	}
	if err := d.ResolveSourceReview(v); err == nil {
		t.Fatal("operator decision was applied twice")
	}
}

func assertIncompleteReviewCoverage(t *testing.T, d *storage.DB, now time.Time, reviewID string, open bool) {
	t.Helper()
	m := NewUnbriefedCVEMonitor(d, config.UnbriefedCVEConfig{MinSources: 2, MinAge: time.Nanosecond, Window: 72 * time.Hour}, quietLogger())
	cases, err := m.Qualifying(context.Background(), now)
	if err != nil || len(cases) != 1 {
		t.Fatalf("review lost qualifying source membership: cases=%d err=%v", len(cases), err)
	}
	c := cases[0]
	if c.CVE() != "CVE-2099-9003" || len(c.sources) != 2 || c.items != 2 {
		t.Fatalf("unexpected coverage: %+v", c)
	}
	if open && (len(c.sourceReviewIDs) != 1 || c.sourceReviewIDs[0] != reviewID) {
		t.Fatalf("open review disappeared from monitor: %+v", c)
	}
	if !open && len(c.sourceReviewIDs) != 0 {
		t.Fatalf("closed review became actionable: %+v", c)
	}
	if cases, err := m.Qualifying(context.Background(), now.Add(80*time.Hour)); err != nil || len(cases) != 0 {
		t.Fatal("canonical replay extended observation window", err)
	}
}

func TestIncompleteDiscoveryReviewSurvivesCanonicalDeliveryAndRestart(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		for _, closed := range []bool{false, true} {
			t.Run(fmt.Sprintf("legacy=%t/closed=%t", legacy, closed), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "review.db")
				d, err := storage.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = d.Close() }()
				client := &claimRetryLLM{}
				newPipeline := func() *Pipeline {
					return New(Config{DB: d, LLMClient: client, QualityThreshold: 1, Logger: quietLogger()})
				}
				p := newPipeline()
				item := deliverIncompleteReview(t, d, incompleteDiscoveryItem())
				if legacy {
					seedLegacyUnsupportedClaim(t, p, item)
				}
				if err := p.processItem(context.Background(), item); err != nil {
					t.Fatalf("legitimate incomplete assessment must finish as open review: %v", err)
				}
				rows, err := d.SourceReviews("", 10)
				if err != nil || len(rows) != 1 {
					t.Fatalf("open review missing: count=%d err=%v", len(rows), err)
				}
				r := rows[0]
				body, err := storage.DecodeSourceReview(r)
				if err != nil || body.Reason != incompleteReviewReason || r.Kind != storage.SourceReviewDiscovery || r.Disposition != storage.SourceReviewOpen {
					t.Fatalf("incomplete context became factual negative: review=%+v err=%v", r, err)
				}
				var state processingCandidate
				if err := yaml.Unmarshal([]byte(body.Candidate), &state); err != nil {
					t.Fatal(err)
				}
				if state.Item.Discovery.ContextComplete || state.ClaimAssessment.Attempts != 1 || !digestPresent(state.ClaimAssessment.RequestDigest) {
					t.Fatal("archive lost exact acquisition/paid assessment")
				}
				if cp, err := d.GetProcessingCheckpoint(item.SourceID); err != nil || cp != nil {
					t.Fatal("completed source retained checkpoint", err)
				}
				if client.checks != 1 || client.qualities != 1 || client.extractions != 1 || client.assemblies != 0 {
					t.Fatalf("unexpected inference: %+v", client)
				}
				// The second declared source legitimately keeps closed cases pending.
				other := scraper.RawItem{SourceID: "nvd:context-review", Source: "nvd", Title: "CVE-2099-9003", Revision: "nvd-r1"}
				raw, _ := json.Marshal(other)
				if err := d.CommitIngestion(other.Source, time.Time{}, []storage.IngestionCandidate{{SourceID: other.SourceID, Source: other.Source, Revision: other.Revision, Payload: string(raw)}}); err != nil {
					t.Fatal(err)
				}
				if closed {
					closeIncompleteReview(t, d, r)
				}
				now := time.Now().Add(time.Hour)
				assertIncompleteReviewCoverage(t, d, now, r.ID, !closed)
				if err := d.Close(); err != nil {
					t.Fatal(err)
				}
				d, err = storage.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				p = newPipeline()
				// Exact redelivery is free; a new query revision must preserve the
				// original review via a proven alias, including after queue pruning.
				if err := p.processItem(context.Background(), item); err != nil {
					t.Fatal(err)
				}
				for _, query := range []string{"second", "third"} {
					current := deliverIncompleteReview(t, d, queryDiscoveryItem(item, query))
					if err := p.processItem(context.Background(), current); err != nil {
						t.Fatal(err)
					}
					if _, err := d.NextIngestionCandidates(50); err != nil {
						t.Fatal(err)
					}
					assertIncompleteReviewCoverage(t, d, now, r.ID, !closed)
					if err := d.Close(); err != nil {
						t.Fatal(err)
					}
					d, err = storage.Open(path)
					if err != nil {
						t.Fatal(err)
					}
					p = newPipeline()
				}
				if client.checks != 1 || client.qualities != 1 || client.extractions != 1 || client.assemblies != 0 {
					t.Fatalf("canonical reuse repeated paid work: %+v", client)
				}
				persisted, err := d.SourceReview(r.ID)
				if err != nil || persisted == nil || !persisted.ObservedAt.Equal(r.ObservedAt) || persisted.Payload != r.Payload || (closed && persisted.Disposition != storage.SourceReviewClosed) {
					t.Fatal("canonical reuse mutated original archive/decision", err)
				}
				// Ordinary completion of a later revision cannot inherit the alias.
				current := deliverIncompleteReview(t, d, queryDiscoveryItem(item, "arbitrary"))
				if err := d.MarkSeenRevision(current.SourceID, current.Source, current.Title, current.Revision, state.Item.EvidenceRevision()); err != nil {
					t.Fatal(err)
				}
				if _, err := d.NextIngestionCandidates(50); err != nil {
					t.Fatal(err)
				}
				m := NewUnbriefedCVEMonitor(d, config.UnbriefedCVEConfig{MinSources: 2, MinAge: time.Nanosecond, Window: 72 * time.Hour}, quietLogger())
				if cases, err := m.Qualifying(context.Background(), now); err != nil || len(cases) != 0 {
					t.Fatal("arbitrary same evidence inherited review membership", err)
				}
			})
		}
	}
}

func TestIncompleteDiscoveryNewDeliveryAcquiresRealHTTPContext(t *testing.T) {
	d := mustOpenTestDB(t)
	defer d.Close()
	client := &claimRetryLLM{}
	incomplete, text := true, strings.Repeat("A synthetic researcher discusses uncertain memory observations. ", 8)
	var providerMu sync.Mutex
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		providerMu.Lock()
		defer providerMu.Unlock()
		_ = json.NewEncoder(w).Encode(scraper.SocialStatus{ID: r.URL.Query().Get("id"), URL: "https://x.com/synthetic/status/209900000000000001", Author: "synthetic", Text: text, Incomplete: incomplete})
	}))
	defer server.Close()
	p := New(Config{DB: d, LLMClient: client, QualityThreshold: 1, Logger: quietLogger(), SocialProvider: &scraper.HTTPStatusProvider{BaseURL: server.URL, Client: server.Client()}})
	item := incompleteDiscoveryItem()
	for i, query := range []string{"first", "query-only", "complete", "content-change"} {
		providerMu.Lock()
		if i == 2 {
			incomplete = false
		}
		if i == 3 {
			text += " Newly acquired different factual context."
		}
		providerMu.Unlock()
		current := deliverIncompleteReview(t, d, queryDiscoveryItem(item, query))
		before := calls.Load()
		if err := p.processItem(context.Background(), current); err != nil {
			t.Fatal(err)
		}
		if calls.Load() <= before {
			t.Fatal("new delivered observation never reached real source resolver")
		}
		expected := max(1, i)
		if client.checks != expected || client.qualities != expected || client.extractions != expected {
			t.Fatalf("query=%s checks=%d qualities=%d extractions=%d expected=%d", query, client.checks, client.qualities, client.extractions, expected)
		}
	}
	if client.assemblies != 0 {
		t.Fatal("unverified source published")
	}
	rows, err := d.SourceReviews("", 10)
	if err != nil || len(rows) != 1 {
		t.Fatal("initial incomplete-context review was lost", err)
	}
	negative, err := d.LatestNegativeSourceReview(item.SourceID)
	if err != nil || negative == nil {
		t.Fatal("actually complete context did not retain ordinary negative disposition", err)
	}
}

func TestIncompleteDiscoveryMalformedAssessmentStaysRetained(t *testing.T) {
	for _, change := range []string{"attempt", "pending", "accepted", "extraction", "claim", "discovery", "issues", "review-hold", "grounding-failure", "policy", "evidence", "digest", "checkpoint-CAS"} {
		t.Run(change, func(t *testing.T) {
			d := mustOpenTestDB(t)
			defer d.Close()
			p := New(Config{DB: d, LLMClient: &claimRetryLLM{}, QualityThreshold: 1, Logger: quietLogger()})
			item := incompleteDiscoveryItem()
			seedLegacyUnsupportedClaim(t, p, item)
			cp, err := d.GetProcessingCheckpoint(item.SourceID)
			if err != nil || cp == nil {
				t.Fatal(err)
			}
			var state processingCandidate
			if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "attempt":
				state.ClaimAssessment.Attempts = 0
			case "pending":
				state.ClaimAssessment.BatchPending = true
			case "accepted":
				state.ClaimAssessment.AcceptedDigest = state.ClaimAssessment.RequestDigest
			case "extraction":
				state.Extraction = nil
			case "claim":
				state.Extraction.ClaimAssessment = nil
			case "discovery":
				state.Item.Discovery = nil
			case "issues":
				state.Issues = nil
			case "review-hold":
				state.ReviewHold = true
			case "grounding-failure":
				state.GroundingFailure = &processingGroundingFailure{Kind: "contract"}
			case "policy":
				state.PolicyKey = "stale"
			case "evidence":
				state.EvidenceKey = "stale"
			case "digest":
				state.ClaimAssessment.RequestDigest = strings.Repeat("a", 64)
			case "checkpoint-CAS":
				next := *cp
				next.Payload += "\n"
				if err := d.PutProcessingCheckpoint(next); err != nil {
					t.Fatal(err)
				}
				cp = &next
			}
			if err := p.completeUnsupportedSource(cp.InputKey, state); err == nil {
				t.Fatal("malformed/stale assessment completed")
			}
			if seen, _ := d.HasSeen(item.SourceID); seen {
				t.Fatal("refused assessment marked seen")
			}
			after, err := d.GetProcessingCheckpoint(item.SourceID)
			if err != nil || after == nil || *after != *cp {
				t.Fatal("refusal changed retained paid checkpoint", err)
			}
			if rows, err := d.SourceReviews("", 10); err != nil || len(rows) != 0 {
				t.Fatal("refusal archived review", err)
			}
		})
	}
}

func TestIncompleteDiscoveryCancelledRefreshCannotConsumeAlias(t *testing.T) {
	d := mustOpenTestDB(t)
	defer d.Close()
	client := &claimRetryLLM{}
	p := New(Config{DB: d, LLMClient: client, QualityThreshold: 1, Logger: quietLogger()})
	item := deliverIncompleteReview(t, d, incompleteDiscoveryItem())
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	current := deliverIncompleteReview(t, d, queryDiscoveryItem(item, "cancelled"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.processItem(ctx, current); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled refresh swallowed: %v", err)
	}
	if seen, _ := d.HasSeenRevision(current.SourceID, current.Revision); seen {
		t.Fatal("cancelled alias marked seen")
	}
	if client.checks != 1 || client.qualities != 1 || client.extractions != 1 {
		t.Fatal("cancellation repeated paid work")
	}
}

func TestIncompleteDiscoveryReuseRefusesNewerDeliveryOrSeenState(t *testing.T) {
	for _, change := range []string{"seen", "delivery"} {
		t.Run(change, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "concurrent.db")
			d, err := storage.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			client := &claimRetryLLM{}
			p := New(Config{DB: d, LLMClient: client, QualityThreshold: 1, Logger: quietLogger()})
			item := deliverIncompleteReview(t, d, incompleteDiscoveryItem())
			if err := p.processItem(context.Background(), item); err != nil {
				t.Fatal(err)
			}
			current := deliverIncompleteReview(t, d, queryDiscoveryItem(item, "racing"))
			// The HTTP resolver is the real acquisition boundary between reading
			// the old binding and its CAS. A failed fetch leaves exact evidence.
			callbackDone := make(chan error, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var callbackErr error
				if change == "seen" {
					callbackErr = d.MarkSeenRevision(item.SourceID, item.Source, "newer current source", "concurrent-newer-revision", item.EvidenceRevision())
				} else {
					newer := queryDiscoveryItem(item, "concurrent-newer")
					newer.Revision = newer.ContentRevision()
					raw, _ := json.Marshal(newer)
					callbackErr = d.CommitIngestion(newer.Source, time.Time{}, []storage.IngestionCandidate{{SourceID: newer.SourceID, Source: newer.Source, Revision: newer.Revision, Payload: string(raw)}})
				}
				callbackDone <- callbackErr
				http.Error(w, "synthetic unavailable", http.StatusServiceUnavailable)
			}))
			defer server.Close()
			p.socialProvider = &scraper.HTTPStatusProvider{BaseURL: server.URL, Client: server.Client()}
			if err := p.processItem(context.Background(), current); err == nil {
				t.Fatal("concurrent newer identity was consumed")
			}
			select {
			case callbackErr := <-callbackDone:
				if callbackErr != nil {
					t.Fatal(callbackErr)
				}
			case <-time.After(time.Second):
				t.Fatal("resolver boundary was not reached")
			}
			if seen, _ := d.HasSeenRevision(current.SourceID, current.Revision); seen {
				t.Fatal("stale delivery marked seen")
			}
			if client.checks != 1 || client.qualities != 1 || client.extractions != 1 {
				t.Fatal("concurrent identity repeated paid work")
			}
			raw, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			var aliases int
			if err := raw.QueryRow(`SELECT COUNT(*) FROM source_review_aliases`).Scan(&aliases); err != nil || aliases != 0 {
				t.Fatal("refused CAS wrote alias", err)
			}
		})
	}
}

func TestIncompleteDiscoveryAliasLifecycleAndCorruption(t *testing.T) {
	for _, change := range []string{"reseed", "ordinary-completion", "alias-evidence", "alias-revision", "archive-candidate", "archive-policy", "archive-digest", "archive-identity", "different-reason", "different-kind", "unrelated-no-alias"} {
		t.Run(change, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "lifecycle.db")
			d, err := storage.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			client := &claimRetryLLM{}
			p := New(Config{DB: d, LLMClient: client, QualityThreshold: 1, Logger: quietLogger()})
			item := deliverIncompleteReview(t, d, incompleteDiscoveryItem())
			if err := p.processItem(context.Background(), item); err != nil {
				t.Fatal(err)
			}
			current := deliverIncompleteReview(t, d, queryDiscoveryItem(item, "alias"))
			if err := p.processItem(context.Background(), current); err != nil {
				t.Fatal(err)
			}
			if _, err := d.NextIngestionCandidates(50); err != nil {
				t.Fatal(err)
			}
			raw, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			var aliases int
			if err := raw.QueryRow(`SELECT COUNT(*) FROM source_review_aliases`).Scan(&aliases); err != nil || aliases != 1 {
				t.Fatal("canonical alias absent", err)
			}
			if change == "reseed" || change == "ordinary-completion" {
				if change == "reseed" {
					if n, err := d.ReseedSource(item.Source, time.Time{}, item.SourceID); err != nil || n != 1 {
						t.Fatal("reseed failed", err)
					}
				} else if err := d.MarkSeenRevision(item.SourceID, item.Source, item.Title, "unrelated-next", item.EvidenceRevision()); err != nil {
					t.Fatal(err)
				}
				if err := raw.QueryRow(`SELECT COUNT(*) FROM source_review_aliases`).Scan(&aliases); err != nil || aliases != 0 {
					t.Fatal("ordinary lifecycle left stale alias", err)
				}
				return
			}
			if strings.HasPrefix(change, "archive-") || change == "different-reason" || change == "different-kind" || change == "unrelated-no-alias" {
				// Corruption injection is confined to this scratch DB. Rehashing
				// the envelope proves validation checks more than its byte digest.
				rows, err := d.SourceReviews("", 10)
				if err != nil || len(rows) != 1 {
					t.Fatal(err)
				}
				r := rows[0]
				body, err := storage.DecodeSourceReview(r)
				if err != nil {
					t.Fatal(err)
				}
				var state processingCandidate
				if err := yaml.Unmarshal([]byte(body.Candidate), &state); err != nil {
					t.Fatal(err)
				}
				switch change {
				case "archive-candidate":
					body.Candidate = "invalid: ["
				case "archive-policy":
					state.PolicyKey = "stale"
				case "archive-digest":
					// Old prompts are unavailable after an upgrade. Only malformed
					// stored fingerprints can be disproved independently of them.
					state.ClaimAssessment.RequestDigest = "not-a-request"
				case "archive-identity":
					state.Item.SourceID = "foreign"
				case "different-reason":
					body.Reason = "checker_metadata_unusable"
				case "different-kind":
					body.Kind, body.Reason = storage.SourceReviewGrounding, "checker_metadata_unusable"
				case "unrelated-no-alias":
					body.Reason = "checker_metadata_unusable"
				}
				if change != "archive-candidate" {
					bytes, err := yaml.Marshal(state)
					if err != nil {
						t.Fatal(err)
					}
					body.Candidate = string(bytes)
				}
				bytes, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				hash := fmt.Sprintf("%x", sha256.Sum256(bytes))
				if _, err := raw.Exec(`DROP TRIGGER source_reviews_immutable`); err != nil {
					t.Fatal(err)
				}
				if _, err := raw.Exec(`UPDATE source_reviews SET id=?,payload_sha256=?,payload=?,kind=? WHERE id=?`, hash, hash, string(bytes), body.Kind, r.ID); err != nil {
					t.Fatal(err)
				}
				if _, err := raw.Exec(`UPDATE source_review_aliases SET review_id=?`, hash); err != nil {
					t.Fatal(err)
				}
				if change == "unrelated-no-alias" {
					// Ordinary completion clears the proven alias. Keep the unrelated
					// archive directly bound to its own revision: it is not reuse proof.
					if err := d.MarkSeenRevision(r.SourceID, r.Source, item.Title, r.Revision, r.EvidenceKey); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				column := "evidence_key"
				if change == "alias-revision" {
					column = "revision"
				}
				// Finite literal column choices are scratch corruption fixtures.
				if _, err := raw.Exec(`UPDATE source_review_aliases SET ` + column + `='corrupt'`); err != nil {
					t.Fatal(err)
				}
				m := NewUnbriefedCVEMonitor(d, config.UnbriefedCVEConfig{}, quietLogger())
				if _, err := m.Qualifying(context.Background(), time.Now()); err == nil {
					t.Fatal("monitor silently dropped a corrupt current alias")
				}
			}
			next := deliverIncompleteReview(t, d, queryDiscoveryItem(item, "after-corruption"))
			beforeCP, err := d.GetProcessingCheckpoint(next.SourceID)
			if err != nil {
				t.Fatal(err)
			}
			err = p.processItem(context.Background(), next)
			if change == "unrelated-no-alias" {
				if err != nil {
					t.Fatal(err)
				}
				if client.checks != 2 || client.qualities != 2 || client.extractions != 2 {
					t.Fatal("ordinary unrelated review prevented fresh work")
				}
				return
			}
			if err == nil {
				t.Fatal("corrupt archive/alias silently reused")
			}
			if seen, _ := d.HasSeenRevision(next.SourceID, next.Revision); seen {
				t.Fatal("corruption marked new revision seen")
			}
			if client.checks != 1 || client.qualities != 1 || client.extractions != 1 {
				t.Fatal("corruption repeated paid inference")
			}
			afterCP, err := d.GetProcessingCheckpoint(next.SourceID)
			if err != nil || (beforeCP == nil) != (afterCP == nil) || (beforeCP != nil && *beforeCP != *afterCP) {
				t.Fatal("corruption changed retained checkpoint", err)
			}
		})
	}
}

func TestIncompleteDiscoveryLateQueryDoesNotRenewCoverageWindow(t *testing.T) {
	for _, subject := range []string{"title", "body", "metadata"} {
		t.Run(subject, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "late-query.db")
			d, err := storage.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			raw, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			item := incompleteDiscoveryItem()
			delete(item.Metadata, "cve")
			switch subject {
			case "title":
				item.Title += " CVE-2099-9003"
			case "body":
				item.Content += " This notice addresses CVE-2099-9003."
				item.BodyCVEsAreSubjects = true
			case "metadata":
				item.Metadata["cve"] = "CVE-2099-9003"
			}
			item = deliverIncompleteReview(t, d, item)
			now := time.Now().UTC()
			oldTime := now.Add(-80 * time.Hour)
			old := oldTime.Format(time.RFC3339Nano)
			if _, err := raw.Exec(`UPDATE ingestion_candidates SET queued_at=? WHERE source_id=?`, old, item.SourceID); err != nil {
				t.Fatal(err)
			}
			client := &claimRetryLLM{}
			p := New(Config{DB: d, LLMClient: client, QualityThreshold: 1, Logger: quietLogger()})
			if err := p.processItem(context.Background(), item); err != nil {
				t.Fatal(err)
			}
			// Use the native time.Time encoding used by completeSeenRevision.
			if _, err := raw.Exec(`UPDATE seen_items SET seen_at=? WHERE source_id=?`, oldTime, item.SourceID); err != nil {
				t.Fatal(err)
			}
			var oldSeenAt string
			if err := raw.QueryRow(`SELECT CAST(seen_at AS TEXT) FROM seen_items WHERE source_id=?`, item.SourceID).Scan(&oldSeenAt); err != nil {
				t.Fatal(err)
			}
			if _, err := d.NextIngestionCandidates(50); err != nil {
				t.Fatal(err)
			}
			for _, source := range []string{"nvd", "oss-security"} {
				other := scraper.RawItem{SourceID: source + ":late-query", Source: source, Title: "CVE-2099-9003", Revision: "other-r1"}
				payload, err := json.Marshal(other)
				if err != nil {
					t.Fatal(err)
				}
				if err := d.CommitIngestion(source, time.Time{}, []storage.IngestionCandidate{{SourceID: other.SourceID, Source: source, Revision: other.Revision, Payload: string(payload)}}); err != nil {
					t.Fatal(err)
				}
			}
			m := NewUnbriefedCVEMonitor(d, config.UnbriefedCVEConfig{MinSources: 3, MinAge: time.Nanosecond, Window: 72 * time.Hour}, quietLogger())
			if cases, err := m.Qualifying(context.Background(), now); err != nil || len(cases) != 0 {
				t.Fatalf("aged source was already in coverage window: old=%s now=%s cases=%+v err=%v", old, now.Format(time.RFC3339Nano), cases, err)
			}
			current := queryDiscoveryItem(item, "late-rotation")
			// Preserve each independent subject form instead of adding a CVE via
			// the query helper's default metadata fixture.
			if subject != "metadata" {
				delete(current.Metadata, "cve")
			}
			current = deliverIncompleteReview(t, d, current)
			if err := p.processItem(context.Background(), current); err != nil {
				t.Fatal(err)
			}
			if _, err := d.NextIngestionCandidates(50); err != nil {
				t.Fatal(err)
			}
			if cases, err := m.Qualifying(context.Background(), time.Now().UTC()); err != nil || len(cases) != 0 {
				t.Fatalf("late query renewed aged %s coverage: cases=%d err=%v", subject, len(cases), err)
			}
			var seenAt string
			if err := raw.QueryRow(`SELECT CAST(seen_at AS TEXT) FROM seen_items WHERE source_id=?`, item.SourceID).Scan(&seenAt); err != nil || seenAt != oldSeenAt {
				t.Fatal("canonical reuse changed observation time", err)
			}
			rows, err := d.SourceReviews("", 10)
			if err != nil || len(rows) != 1 || rows[0].ObservedAt.Format(time.RFC3339Nano) != old {
				t.Fatal("aged review is not retained in paged operator queue", err)
			}
			if client.checks != 1 || client.qualities != 1 || client.extractions != 1 {
				t.Fatal("late query repeated paid work")
			}
		})
	}
}

func TestArchivedDiscoveryDecisionSurvivesPolicyChangeWithoutPaidWork(t *testing.T) {
	for _, disposition := range []string{"open", "closed", "negative"} {
		for _, prefetch := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/prefetch=%t", disposition, prefetch), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "future-policy.db")
				d, err := storage.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = d.Close() }()
				item := incompleteDiscoveryItem()
				item.Discovery.ContextComplete = disposition == "negative"
				item = deliverIncompleteReview(t, d, item)
				initial := &claimRetryLLM{}
				p := New(Config{DB: d, LLMClient: initial, QualityThreshold: 1, ProcessingPolicy: "historical-provider/model", Logger: quietLogger()})
				if err := p.processItem(context.Background(), item); err != nil {
					t.Fatal(err)
				}
				var id string
				raw, err := sql.Open("sqlite", path)
				if err != nil {
					t.Fatal(err)
				}
				if err := raw.QueryRow(`SELECT id FROM source_reviews WHERE source_id=?`, item.SourceID).Scan(&id); err != nil {
					t.Fatal(err)
				}
				_ = raw.Close()
				r, err := d.SourceReview(id)
				if err != nil || r == nil {
					t.Fatal("initial archive absent", err)
				}
				if disposition == "closed" {
					closeIncompleteReview(t, d, *r)
				}
				if err := d.Close(); err != nil {
					t.Fatal(err)
				}
				d, err = storage.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				next := &discoveryHoldProbeClient{}
				cfg := Config{DB: d, LLMClient: &next.claimRetryLLM, QualityThreshold: 1, ProcessingPolicy: "future-provider/future-model", Logger: quietLogger()}
				if prefetch {
					cfg.LLMClient = next
				}
				p = New(cfg)
				current := deliverIncompleteReview(t, d, queryDiscoveryItem(item, "after-release"))
				if prefetch {
					p.prefetchItems(context.Background(), []scraper.RawItem{current})
					if seen, err := d.HasSeenRevision(current.SourceID, current.Revision); err != nil || seen {
						t.Fatal("speculative prefetch completed archived source", err)
					}
					if queued, err := d.IngestionCandidateForRevision(current.SourceID, current.Revision); err != nil || queued == nil {
						t.Fatal("speculative prefetch consumed delivery", err)
					}
					if next.prefetched != 0 {
						t.Fatal("archive proof failed before speculative paid planning")
					}
				}
				if err := p.Process(context.Background(), []scraper.RawItem{current}); err != nil {
					t.Fatal(err)
				}
				if seen, err := d.HasSeenRevision(current.SourceID, current.Revision); err != nil || !seen {
					t.Fatal("intact archived decision dead-ended after policy change", err)
				}
				if next.prefetched != 0 || next.checks != 0 || next.qualities != 0 || next.extractions != 0 || next.assemblies != 0 {
					t.Fatalf("release/model change repeated paid archive work: %+v", next)
				}
				after, err := d.SourceReview(id)
				if err != nil || after == nil || after.ID != r.ID || after.Payload != r.Payload || !after.ObservedAt.Equal(r.ObservedAt) || (disposition == "closed" && after.Disposition != storage.SourceReviewClosed) {
					t.Fatal("release/model change modified immutable archive/decision", err)
				}
				other := scraper.RawItem{SourceID: "nvd:future-policy", Source: "nvd", Title: "CVE-2099-9003", Revision: "other-r1"}
				payload, err := json.Marshal(other)
				if err != nil {
					t.Fatal(err)
				}
				if err := d.CommitIngestion(other.Source, time.Time{}, []storage.IngestionCandidate{{SourceID: other.SourceID, Source: other.Source, Revision: other.Revision, Payload: string(payload)}}); err != nil {
					t.Fatal(err)
				}
				if _, err := d.NextIngestionCandidates(50); err != nil {
					t.Fatal(err)
				}
				assertIncompleteReviewCoverage(t, d, time.Now().Add(time.Hour), id, disposition == "open")
			})
		}
	}
}

func TestSourceReviewInitialHandoffDoesNotRenewAgedCoverage(t *testing.T) {
	for _, disposition := range []string{"technical", "negative"} {
		for _, subject := range []string{"title", "body", "metadata"} {
			t.Run(disposition+"/"+subject, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "aged-handoff.db")
				d, err := storage.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer d.Close()
				raw, err := sql.Open("sqlite", path)
				if err != nil {
					t.Fatal(err)
				}
				defer raw.Close()
				item := incompleteDiscoveryItem()
				item.Discovery.ContextComplete = disposition == "negative"
				delete(item.Metadata, "cve")
				switch subject {
				case "title":
					item.Title += " CVE-2099-9003"
				case "body":
					item.Content += " This source addresses CVE-2099-9003."
					item.BodyCVEsAreSubjects = true
				case "metadata":
					item.Metadata["cve"] = "CVE-2099-9003"
				}
				item = deliverIncompleteReview(t, d, item)
				observed := time.Now().UTC().Add(-80 * time.Hour)
				if _, err := raw.Exec(`UPDATE ingestion_candidates SET queued_at=? WHERE source_id=?`, observed.Format(time.RFC3339Nano), item.SourceID); err != nil {
					t.Fatal(err)
				}
				for _, source := range []string{"nvd", "oss-security"} {
					other := scraper.RawItem{SourceID: source + ":initial-aged", Source: source, Title: "CVE-2099-9003", Revision: "other-r1"}
					payload, err := json.Marshal(other)
					if err != nil {
						t.Fatal(err)
					}
					if err := d.CommitIngestion(source, time.Time{}, []storage.IngestionCandidate{{SourceID: other.SourceID, Source: source, Revision: other.Revision, Payload: string(payload)}}); err != nil {
						t.Fatal(err)
					}
				}
				m := NewUnbriefedCVEMonitor(d, config.UnbriefedCVEConfig{MinSources: 3, MinAge: time.Nanosecond, Window: 72 * time.Hour}, quietLogger())
				if cases, err := m.Qualifying(context.Background(), time.Now()); err != nil || len(cases) != 0 {
					t.Fatal("aged queue fixture already qualified", err)
				}
				client := &claimRetryLLM{}
				p := New(Config{DB: d, LLMClient: client, QualityThreshold: 1, Logger: quietLogger()})
				before := time.Now().UTC()
				if err := p.processItem(context.Background(), item); err != nil {
					t.Fatal(err)
				}
				if _, err := d.NextIngestionCandidates(50); err != nil {
					t.Fatal(err)
				}
				if cases, err := m.Qualifying(context.Background(), time.Now()); err != nil || len(cases) != 0 {
					t.Fatalf("initial %s handoff renewed aged %s coverage: cases=%d err=%v", disposition, subject, len(cases), err)
				}
				var id string
				if err := raw.QueryRow(`SELECT id FROM source_reviews WHERE source_id=?`, item.SourceID).Scan(&id); err != nil {
					t.Fatal(err)
				}
				r, err := d.SourceReview(id)
				if err != nil || r == nil || !r.ObservedAt.Equal(observed) || r.CreatedAt.Before(before) {
					t.Fatal("archive observation/creation clocks changed", err)
				}
				rows, err := d.SourceReviews("", 10)
				expected := 0
				if disposition == "technical" {
					expected = 1
				}
				if err != nil || len(rows) != expected {
					t.Fatal("aged open review disappeared from paged operator list", err)
				}
				var seenAt time.Time
				if err := raw.QueryRow(`SELECT seen_at FROM seen_items WHERE source_id=?`, item.SourceID).Scan(&seenAt); err != nil || !seenAt.Equal(observed) {
					t.Fatal("handoff changed bound source observation time", err)
				}
				if cp, err := d.GetProcessingCheckpoint(item.SourceID); err != nil || cp != nil {
					t.Fatal("source handoff retained checkpoint", err)
				}
				if client.checks != 1 || client.qualities != 1 || client.extractions != 1 || client.assemblies != 0 {
					t.Fatal("unexpected initial handoff paid/publication behavior")
				}
			})
		}
	}
}
