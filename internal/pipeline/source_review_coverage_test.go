package pipeline

// P1 regression ledger: metadata/body-only subjects survive real terminal
// handoff at min_sources=3, without retitling, duplicate observations, stale
// revision attribution, window extension, or changing closed/negative action.
import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

func TestSourceReviewHandoffPreservesDeclaredSubjectsAtMinSources(t *testing.T) {
	for _, subject := range []string{"metadata", "authoritative-body"} {
		for _, disposition := range []string{"technical", "negative", "operator-closed"} {
			t.Run(subject+"/"+disposition, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "subjects.db")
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
				const cve = "CVE-2099-9003"
				item := recoveryItem()
				item.Title = "Windows security notice"
				client := &claimRetryLLM{}
				if disposition == "negative" {
					item = claimRetryItem()
					item.Title = "Research source observation"
				}
				if subject == "metadata" {
					item.Metadata = map[string]string{"cve": cve, "cves": cve + "," + cve}
				} else {
					item.Content += " This source declares " + cve + ". Fixes " + cve + "."
					item.BodyCVEsAreSubjects = true
				}
				title := item.Title
				now := time.Now()
				first := now.Add(-8 * time.Hour).UTC()
				p := New(Config{DB: d, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 1, RetryBackoff: time.Minute, QualityThreshold: 1})
				p.cveVerifier = nil
				if disposition == "negative" {
					item.Revision = item.ContentRevision()
					payload, _ := json.Marshal(item)
					if err := d.CommitIngestion(item.Source, time.Time{}, []storage.IngestionCandidate{{SourceID: item.SourceID, Source: item.Source, Revision: item.Revision, Payload: string(payload)}}); err != nil {
						t.Fatal(err)
					}
					seedLegacyUnsupportedClaim(t, p, item)
				} else {
					recoverySeed(t, p, item, 1)
				}
				if _, err := raw.Exec(`UPDATE ingestion_candidates SET queued_at=? WHERE source_id=?`, first.Format(time.RFC3339Nano), item.SourceID); err != nil {
					t.Fatal(err)
				}
				// Completed/closed observations must remain members while another source
				// legitimately keeps the CVE stuck; an open technical review is its own hold.
				for i, source := range []string{"nvd", "oss-security"} {
					id := source + ":other"
					if disposition != "technical" && i == 0 {
						other := scraper.RawItem{SourceID: id, Source: source, Title: cve, Revision: "r1"}
						payload, _ := json.Marshal(other)
						if err := d.CommitIngestion(source, time.Time{}, []storage.IngestionCandidate{{SourceID: id, Source: source, Revision: "r1", Payload: string(payload)}}); err != nil {
							t.Fatal(err)
						}
						if _, err := raw.Exec(`UPDATE ingestion_candidates SET queued_at=? WHERE source_id=?`, now.Add(-7*time.Hour).UTC().Format(time.RFC3339Nano), id); err != nil {
							t.Fatal(err)
						}
					} else if err := d.MarkSeenRevision(id, source, cve, "r1"); err != nil {
						t.Fatal(err)
					}
				}
				m := NewUnbriefedCVEMonitor(d, config.UnbriefedCVEConfig{}, quietLogger())
				before, err := m.Qualifying(context.Background(), now)
				if err != nil || len(before) != 1 {
					t.Fatalf("fixture must qualify before handoff at min_sources3: cases=%d err=%v", len(before), err)
				}
				if before[0].CVE() != cve || len(before[0].sources) != 3 || before[0].items != 3 || !before[0].first.Equal(first) {
					t.Fatalf("independent before observation mismatch: %+v", before[0])
				}
				if disposition == "negative" {
					if err := p.processItem(context.Background(), item); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := p.processItem(context.Background(), item); err != nil {
						t.Fatal(err)
					}
					recoveryExpire(t, d, item.SourceID)
					if err := p.processItem(context.Background(), item); err != nil {
						t.Fatal(err)
					}
				}
				if cp, err := d.GetProcessingCheckpoint(item.SourceID); err != nil || cp != nil {
					t.Fatal("real terminal handoff did not remove CP", err)
				}
				var storedTitle string
				if err := raw.QueryRow(`SELECT title FROM seen_items WHERE source_id=?`, item.SourceID).Scan(&storedTitle); err != nil || storedTitle != title {
					t.Fatal("handoff changed source title", storedTitle, err)
				}
				if disposition == "operator-closed" {
					rows, err := d.SourceReviews("", 10)
					if err != nil || len(rows) != 1 {
						t.Fatal("exact technical review absent", err)
					}
					r := rows[0]
					decision := storage.SourceReviewDecision{ReviewID: r.ID, Decision: "source_not_actionable", Operator: "synthetic reviewer", Reason: "source assessment complete", OriginalSHA256: r.PayloadSHA256}
					receipt, _ := json.Marshal(decision)
					receiptPath := filepath.Join(t.TempDir(), "decision.json")
					f, err := os.OpenFile(receiptPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := f.Write(receipt); err != nil {
						t.Fatal(err)
					}
					if err := f.Sync(); err != nil {
						t.Fatal(err)
					}
					if err := f.Close(); err != nil {
						t.Fatal(err)
					}
					folder, err := os.Open(filepath.Dir(receiptPath))
					if err != nil {
						t.Fatal(err)
					}
					if err := folder.Sync(); err != nil {
						t.Fatal(err)
					}
					_ = folder.Close()
					decision.ReceiptPath = receiptPath
					decision.ReceiptSHA256 = fmt.Sprintf("%x", sha256.Sum256(receipt))
					if err := d.ResolveSourceReview(decision); err != nil {
						t.Fatal(err)
					}
				}
				// Repeated same-evidence history is legitimate; keep only one source/item.
				if disposition == "technical" {
					rows, err := d.SourceReviews("", 10)
					if err != nil || len(rows) != 1 {
						t.Fatal(err)
					}
					body, err := storage.DecodeSourceReview(rows[0])
					if err != nil {
						t.Fatal(err)
					}
					var state processingCandidate
					if err := yaml.Unmarshal([]byte(body.Candidate), &state); err != nil {
						t.Fatal(err)
					}
					state.AttemptID = "distinct-synthetic-assessment"
					key := p.processingInputKey(state.Item)
					if err := p.saveCandidate(key, state, time.Time{}); err != nil {
						t.Fatal(err)
					}
					if err := p.completeCandidateSourceReview(key, state, storage.SourceReviewGrounding, storage.SourceReviewOpen); err != nil {
						t.Fatal(err)
					}
				}
				after, err := m.Qualifying(context.Background(), now)
				if err != nil || len(after) != 1 {
					t.Fatalf("terminal handoff lost %s subject observation (%s): cases=%d err=%v", subject, disposition, len(after), err)
				}
				c := after[0]
				if c.CVE() != cve || len(c.sources) != 3 || c.items != 3 || len(c.ids) != 3 || !c.first.Equal(first) || c.age != before[0].age {
					t.Fatalf("handoff changed subject/source/count/observation time: before=%+v after=%+v", before[0], c)
				}
				if disposition == "technical" {
					if !strings.Contains(c.states, "quarantined=1") || len(c.sourceReviewIDs) != 1 {
						t.Fatalf("open technical disposition lost or duplicated: %+v", c)
					}
				} else if strings.Contains(c.states, "quarantined") || len(c.sourceReviewIDs) != 0 || !strings.Contains(c.states, "queued=1 seen=2") {
					t.Fatalf("completed assessment became actionable or vanished: %+v", c)
				}
				if cases, err := m.Qualifying(context.Background(), now.Add(80*time.Hour)); err != nil || len(cases) != 0 {
					t.Fatal("archived subjects extended monitor window", err)
				}
				completeDelivered := func(current scraper.RawItem, evidence string) {
					t.Helper()
					payload, err := json.Marshal(current)
					if err != nil {
						t.Fatal(err)
					}
					if err := d.CommitIngestion(current.Source, time.Time{}, []storage.IngestionCandidate{{SourceID: current.SourceID, Source: current.Source, Revision: current.ContentRevision(), Payload: string(payload)}}); err != nil {
						t.Fatal(err)
					}
					// Ordinary delivery prunes superseded queue revisions before
					// processing. MarkSeen alone cannot emulate that lifecycle.
					delivered, err := d.NextIngestionCandidates(50)
					if err != nil {
						t.Fatal(err)
					}
					found := false
					for _, candidate := range delivered {
						found = found || (candidate.SourceID == current.SourceID && candidate.Revision == current.ContentRevision())
					}
					if !found {
						t.Fatal("new source revision was not actually delivered")
					}
					if err := d.MarkSeenRevision(current.SourceID, current.Source, current.Title, current.ContentRevision(), evidence); err != nil {
						t.Fatal(err)
					}
				}
				// A new completed revision of identical evidence is an ordinary seen
				// observation: an older exact review must not supply its subjects/hold.
				var archivedEvidence string
				if err := raw.QueryRow(`SELECT evidence_key FROM seen_evidence WHERE source_id=?`, item.SourceID).Scan(&archivedEvidence); err != nil {
					t.Fatal(err)
				}
				revisionOnly := item
				revisionOnly.Revision = "next-revision-same-evidence"
				completeDelivered(revisionOnly, archivedEvidence)
				if cases, err := m.Qualifying(context.Background(), now); err != nil || len(cases) != 0 {
					t.Fatal("older exact review attributed to another completed revision of the same evidence", err)
				}
				// A genuinely changed current semantic revision cannot inherit old CVEs.
				revised := item
				revised.Content += " New independent source evidence."
				revised.Metadata = map[string]string{"cve": "CVE-2099-9998"}
				revised.BodyCVEsAreSubjects = false
				revised.Revision = "new-revision"
				completeDelivered(revised, revised.EvidenceRevision())
				if cases, err := m.Qualifying(context.Background(), now); err != nil || len(cases) != 0 {
					t.Fatal("older review subjects attributed to a different current evidence revision", err)
				}
				// Ordinary seen title membership stays visible without inheriting an
				// archive's older timestamp, technical disposition, or subjects.
				revised.Title = cve
				revised.Revision = "ordinary-title-revision"
				completeDelivered(revised, revised.EvidenceRevision())
				ordinary, err := m.Qualifying(context.Background(), now)
				if err != nil {
					t.Fatal(err)
				}
				if disposition == "technical" {
					if len(ordinary) != 0 {
						t.Fatal("ordinary all-seen title observation inherited a technical hold")
					}
				} else if len(ordinary) != 1 || ordinary[0].states != "queued=1 seen=2" || len(ordinary[0].sourceReviewIDs) != 0 || !ordinary[0].first.Equal(now.Add(-7*time.Hour)) {
					t.Fatalf("ordinary title observation lost membership or inherited old archive state/time: %+v", ordinary)
				}
				t.Logf("%s %s: before3sources/checkpoint, after3sources/%s, same title/time, no duplicate or stale/window observation", subject, disposition, c.states)
			})
		}
	}
}

// The storage archive is deliberately opaque. The observation reader must
// validate the retained candidate against the immutable row before using it.
func TestSourceReviewEvidenceRejectsUnboundCandidate(t *testing.T) {
	for _, mismatch := range []string{"source-id", "source", "revision", "evidence", "attempt"} {
		t.Run(mismatch, func(t *testing.T) {
			d, err := storage.Open(filepath.Join(t.TempDir(), "unbound.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			item := recoveryItem()
			item.Metadata = map[string]string{"cve": "CVE-2099-9003"}
			item.Revision = "r1"
			state := processingCandidate{Item: item, AttemptID: "assessment"}
			switch mismatch {
			case "source-id":
				state.Item.SourceID = "other:private-identity"
			case "source":
				state.Item.Source = "other-source"
			case "revision":
				state.Item.Revision = "other-revision"
			case "evidence":
				state.Item.Content += " Different evidence."
			case "attempt":
				state.AttemptID = "other-assessment"
			}
			candidate, err := yaml.Marshal(state)
			if err != nil {
				t.Fatal(err)
			}
			cp := storage.ProcessingCheckpoint{SourceID: item.SourceID, InputKey: "synthetic-input", Payload: string(candidate)}
			if err := d.PutProcessingCheckpoint(cp); err != nil {
				t.Fatal(err)
			}
			body := storage.SourceReviewPayload{Version: storage.SourceReviewVersion, Kind: storage.SourceReviewGrounding, SourceID: item.SourceID, Source: item.Source, Revision: item.Revision, InputKey: cp.InputKey, AttemptID: "assessment", Reason: "checker_metadata_unusable", Subcode: "unknown", Candidate: cp.Payload}
			payload, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			id := fmt.Sprintf("%x", sha256.Sum256(payload))
			review := storage.SourceReview{ID: id, SourceID: item.SourceID, Source: item.Source, Revision: item.Revision, InputKey: cp.InputKey, AttemptID: body.AttemptID, Payload: string(payload), PayloadSHA256: id, Kind: body.Kind, Disposition: storage.SourceReviewOpen}
			if err := d.CompleteSourceReview(review, cp, item.Title, item.EvidenceRevision()); err != nil {
				t.Fatal(err)
			}
			m := NewUnbriefedCVEMonitor(d, config.UnbriefedCVEConfig{}, quietLogger())
			_, err = m.Qualifying(context.Background(), time.Now())
			if err == nil {
				t.Fatal("unbound retained candidate accepted by coverage reader")
			}
			for _, private := range []string{item.SourceID, item.Title, "other:private-identity", cp.InputKey} {
				if strings.Contains(err.Error(), private) {
					t.Fatal("coverage diagnostic exposed private source/request data")
				}
			}
		})
	}
}
