package publisher

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

func paidAckServer(t *testing.T, p *Publisher, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	p.settings.SiteURL = srv.URL
	if p.admissionState == nil {
		p.admissionState = &paidPublicationAdmission{}
	}
	p.admissionState.ackTransport = srv.Client().Transport
	return srv
}
func paidFeedCommit(t *testing.T, s *feedstore.Store, id string) feedstore.Source {
	t.Helper()
	ctx := context.Background()
	h, g, e := s.ReadHead(ctx, feedstore.Feed)
	var base *feedstore.Head
	if e == nil {
		base = &h
	} else if e != feedstore.ErrNotFound {
		t.Fatal(e)
	}
	out, e := s.Commit(ctx, feedstore.Feed, base, g, feedstore.Operation{ID: id, PayloadSHA256: strings.Repeat("b", 64)}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	return feedstore.Source{Sequence: out.Sequence, Root: out.Root}
}
func paidWebCommit(t *testing.T, s *feedstore.Store, source feedstore.Source, id string) feedstore.Source {
	t.Helper()
	ctx := context.Background()
	h, g, e := s.ReadHead(ctx, feedstore.Web)
	var base *feedstore.Head
	if e == nil {
		base = &h
	} else if e != feedstore.ErrNotFound {
		t.Fatal(e)
	}
	out, e := s.Commit(ctx, feedstore.Web, base, g, feedstore.Operation{ID: id, PayloadSHA256: strings.Repeat("c", 64)}, &source, nil)
	if e != nil {
		t.Fatal(e)
	}
	return feedstore.Source{Sequence: out.Sequence, Root: out.Root}
}
func paidOwed(p *Publisher, src feedstore.Source, id string) storage.PaidServedReceipt {
	return storage.PaidServedReceipt{Incident: strings.Repeat("d", 64), Fingerprint: p.storageFingerprint(), AttemptID: id, Digest: strings.Repeat("b", 64), Root: src.Root, Sequence: src.Sequence}
}
func TestPaidServedAckVerifiesEqualAndContiguousDescendant(t *testing.T) {
	for _, descendant := range []bool{false, true} {
		t.Run(fmt.Sprint(descendant), func(t *testing.T) {
			p, s, _, _ := storagePublisherFixture(t)
			var web, source feedstore.Source
			paidAckServer(t, p, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/_feed/publication" || r.Header.Get("Authorization") != "" || r.Header.Get("Cache-Control") != "no-cache, no-store" {
					t.Error("unsafe ack request", r.URL, r.Header)
				}
				json.NewEncoder(w).Encode(map[string]any{"schema": "feed-web-ack-v1", "web": web, "source": source})
			})
			p.tokenFn = func() string { t.Error("Git token requested for public ack"); return "secret" }
			p.settings.SiteURL += "/configured/path"
			owed := paidFeedCommit(t, s, "owed")
			source = owed
			if descendant {
				source = paidFeedCommit(t, s, "next")
			}
			web = paidWebCommit(t, s, source, "web")
			if e := p.verifyPaidServedReceipts(context.Background(), []storage.PaidServedReceipt{paidOwed(p, owed, "owed")}); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestPaidServedAckFailsClosed(t *testing.T) {
	for _, kind := range []string{"stale", "stale-web", "rollback", "fork", "broken-sequence", "missing-root", "wrong-web-source", "wrong-operation", "404", "truncated", "duplicate", "nested-duplicate", "unknown-schema", "null", "trailing", "unknown-field", "case-alias", "utf8", "oversized", "redirect", "unavailable", "credentials", "timeout", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			p, s, _, endpoint := storagePublisherFixture(t)
			var web, source feedstore.Source
			var body string
			server := paidAckServer(t, p, func(w http.ResponseWriter, r *http.Request) {
				if kind == "404" {
					w.WriteHeader(404)
					return
				}
				if kind == "redirect" {
					http.Redirect(w, r, "/elsewhere", http.StatusFound)
					return
				}
				if kind == "timeout" {
					<-r.Context().Done()
					return
				}
				if body != "" {
					fmt.Fprint(w, body)
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"schema": "feed-web-ack-v1", "web": web, "source": source})
			})
			old := paidFeedCommit(t, s, "old")
			oldWeb := paidWebCommit(t, s, old, "old-web")
			owed := paidFeedCommit(t, s, "owed")
			source = owed
			web = paidWebCommit(t, s, source, "web")
			receipt := paidOwed(p, owed, "owed")
			valid, _ := json.Marshal(paidPublicAck{Schema: "feed-web-ack-v1", Web: web, Source: source})
			switch kind {
			case "stale":
				source = old
			case "stale-web":
				paidWebCommit(t, s, source, "newer-web-same-source")
			case "rollback":
				source = old
				web = oldWeb
				paidSetWebHead(t, s, endpoint, oldWeb)
			case "fork", "broken-sequence", "missing-root":
				previous := old.Root
				sequence := uint64(3)
				if kind == "broken-sequence" {
					previous = owed.Root
					sequence = 4
				}
				if kind == "fork" {
					previous = paidRawFeedRoot(t, endpoint, 2, old.Root, "fork-two")
				}
				if kind == "missing-root" {
					previous = feedstore.Ref{SHA256: strings.Repeat("f", 64), Size: 100}
				}
				source = feedstore.Source{Sequence: sequence, Root: paidRawFeedRoot(t, endpoint, sequence, previous, "fork-three")}
				web = paidWebCommit(t, s, source, "fork-web")
			case "wrong-web-source":
				source = paidFeedCommit(t, s, "later")
			case "wrong-operation":
				receipt.AttemptID = "unrelated"
			case "truncated":
				body = `{"schema":`
			case "duplicate":
				body = strings.Replace(string(valid), `"schema":`, `"schema":"feed-web-ack-v1","schema":`, 1)
			case "nested-duplicate":
				body = strings.Replace(string(valid), `"sequence":`, fmt.Sprintf(`"sequence":%d,"sequence":`, web.Sequence), 1)
			case "unknown-schema":
				body = strings.Replace(string(valid), "feed-web-ack-v1", "feed-web-ack-v2", 1)
			case "null":
				body = `{"schema":"feed-web-ack-v1","web":null,"source":null}`
			case "trailing":
				body = string(valid) + ` {}`
			case "unknown-field":
				body = strings.TrimSuffix(string(valid), "}") + `,"extra":1}`
			case "case-alias":
				body = strings.Replace(string(valid), `"schema":`, `"Schema":`, 1)
			case "utf8":
				body = string([]byte{0xff})
			case "oversized":
				body = strings.Repeat(" ", 16385)
			case "unavailable":
				server.Close()
			case "credentials":
				p.settings.SiteURL = strings.Replace(p.settings.SiteURL, "https://", "https://user:secret@", 1)
				receipt.Fingerprint = p.storageFingerprint()
			}
			ctx := context.Background()
			if kind == "timeout" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 20*time.Millisecond)
				defer cancel()
			}
			if kind == "cancelled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if e := p.verifyPaidServedReceipts(ctx, []storage.PaidServedReceipt{receipt}); e == nil {
				t.Fatal("unsafe ack accepted")
			}
		})
	}
}
func paidUploadFixture(t *testing.T, endpoint, name string, generation int64, raw []byte) {
	t.Helper()
	target := fmt.Sprintf("%s/upload/storage/v1/b/test/o?name=%s&ifGenerationMatch=%d", endpoint, url.QueryEscape(name), generation)
	response, e := http.Post(target, "application/json", bytes.NewReader(raw))
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	io.Copy(io.Discard, response.Body)
	if response.StatusCode != 200 {
		t.Fatalf("fixture upload: %d", response.StatusCode)
	}
}
func paidSetWebHead(t *testing.T, s *feedstore.Store, endpoint string, web feedstore.Source) {
	t.Helper()
	_, g, e := s.ReadHead(context.Background(), feedstore.Web)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(feedstore.Head{Schema: "feedstore-head-v1", Namespace: feedstore.Web, Sequence: web.Sequence, Root: web.Root})
	paidUploadFixture(t, endpoint, "public-catalog/web/head/current.json", g, raw)
}
func paidRawFeedRoot(t *testing.T, endpoint string, sequence uint64, previous feedstore.Ref, id string) feedstore.Ref {
	t.Helper()
	raw, _ := json.Marshal(feedstore.Root{Schema: "feedstore-root-v1", Namespace: feedstore.Feed, Sequence: sequence, Previous: &previous, Operation: feedstore.Operation{ID: id, PayloadSHA256: strings.Repeat("b", 64)}, Shards: map[string]feedstore.Ref{}})
	ref := feedstore.Ref{SHA256: ComputeChecksum(raw), Size: int64(len(raw))}
	paidUploadFixture(t, endpoint, "public-catalog/feed/snapshots/sha256/"+ref.SHA256+".json", 0, raw)
	return ref
}
func TestPaidServedAncestryBoundExhaustion(t *testing.T) {
	p, s, _, _ := storagePublisherFixture(t)
	owed := paidFeedCommit(t, s, "owed")
	later := paidFeedCommit(t, s, "later")
	if e := p.verifyPaidFeedCoverage(context.Background(), later, []storage.PaidServedReceipt{paidOwed(p, owed, "owed")}, 1); e == nil {
		t.Fatal("exhaustion accepted")
	}
}

func paidLiveAck(t *testing.T, p *Publisher, s *feedstore.Store, render bool) {
	t.Helper()
	paidAckServer(t, p, func(w http.ResponseWriter, r *http.Request) {
		if render {
			head, _, e := s.ReadHead(r.Context(), feedstore.Feed)
			if e == nil {
				paidWebCommit(t, s, feedstore.Source{Sequence: head.Sequence, Root: head.Root}, fmt.Sprintf("render-%d", head.Sequence))
			}
		}
		head, _, e := s.ReadHead(r.Context(), feedstore.Web)
		if e != nil {
			w.WriteHeader(404)
			return
		}
		root, e := s.ReadRoot(r.Context(), feedstore.Web, head.Root)
		if e != nil {
			w.WriteHeader(503)
			return
		}
		json.NewEncoder(w).Encode(paidPublicAck{Schema: "feed-web-ack-v1", Web: feedstore.Source{Sequence: head.Sequence, Root: head.Root}, Source: *root.Source})
	})
}
func reopenPaidServedPublisher(t *testing.T, p *Publisher, db *storage.DB, s *feedstore.Store) (*Publisher, *storage.DB, *paidadmission.Gate) {
	t.Helper()
	path, e := db.PublicationJournalPath()
	if e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	freshDB, e := storage.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = freshDB.Close() })
	fresh := New("", p.publicKey, nil, p.logger, WithBackend("gcs"), WithOutbox(freshDB), WithPublicationJournal(freshDB), WithPublicationSettings(p.settings), WithPaidAdmissionMigrationSink(p.admissionState.migrationSink))
	fresh.feedStore = s
	fresh.UseSegmented = true
	fresh.admissionNow = p.admissionNow
	gate := paidadmission.New()
	WithPaidAdmission(gate)(fresh)
	fresh.admissionState.ackTransport = p.admissionState.ackTransport
	if e = fresh.InitializePaidAdmission(); e != nil {
		t.Fatal(e)
	}
	return fresh, freshDB, gate
}
func TestPaidServedDrainedRestartRetainsOwedUntilPublicAck(t *testing.T) {
	p, s, db, _ := storagePublisherFixture(t)
	p.UseSegmented = true
	if e := p.PublishDraft(outboxBriefYAML("served", "Served"), "draft", "claim"); e != nil {
		t.Fatal(e)
	}
	p.draftPublished = func(DraftPublication) error {
		_, receipts, e := db.LoadPaidServedReceipts()
		if e != nil || len(receipts) != 1 {
			t.Errorf("callback preceded owed persistence: %+v %v", receipts, e)
		}
		return fmt.Errorf("callback unavailable")
	}
	gate := paidadmission.New()
	WithPaidAdmission(gate)(p)
	paidLiveAck(t, p, s, false)
	now := time.Now().UTC()
	p.admissionNow = func() time.Time { return now }
	if e := p.InitializePaidAdmission(); e != nil {
		t.Fatal(e)
	}
	if e := p.RetryPaidAdmission(context.Background()); e == nil {
		t.Fatal("callback failure hidden")
	}
	assertAdmissionHeld(t, db, gate)
	_, owed, e := db.LoadPaidServedReceipts()
	if e != nil || len(owed) != 1 {
		t.Fatalf("owed not durable %+v %v", owed, e)
	}
	hold, _, _ := db.LoadPaidAdmission()
	now = hold.RetryAt
	p, db, gate = reopenPaidServedPublisher(t, p, db, s)
	p.draftPublished = func(DraftPublication) error { return nil }
	if e = p.RetryPaidAdmission(context.Background()); e == nil {
		t.Fatal("Feed-only completion released admission")
	}
	assertAdmissionHeld(t, db, gate)
	if rows, e := db.ListPublishOutbox(); e != nil || len(rows) != 0 {
		t.Fatalf("callback did not drain %+v %v", rows, e)
	}
	if a, e := db.UnresolvedPublicationAttempt("feed"); e != nil || a != nil {
		t.Fatalf("attempt not complete %+v %v", a, e)
	}
	hold, _, _ = db.LoadPaidAdmission()
	now = hold.RetryAt
	fresh, freshDB, freshGate := reopenPaidServedPublisher(t, p, db, s)
	if !freshGate.Closed() {
		t.Fatal("drained restart forgot owed receipt")
	}
	if e = fresh.RetryPaidAdmission(context.Background()); e == nil {
		t.Fatal("drained restart accepted missing Web")
	}
	assertAdmissionHeld(t, freshDB, freshGate)
	source := feedstore.Source{Sequence: owed[0].Sequence, Root: owed[0].Root}
	paidWebCommit(t, s, source, "served-web")
	// A process may die after ack but before the atomic clear: the owed record
	// remains, and the next retry must obtain a fresh acknowledgment again.
	if e = fresh.verifyPaidServedReceipts(context.Background(), owed); e != nil {
		t.Fatal(e)
	}
	assertAdmissionHeld(t, freshDB, freshGate)
	hold, _, _ = freshDB.LoadPaidAdmission()
	now = hold.RetryAt
	fresh, freshDB, freshGate = reopenPaidServedPublisher(t, fresh, freshDB, s)
	if e = fresh.RetryPaidAdmission(context.Background()); e != nil {
		t.Fatal(e)
	}
	if freshGate.Closed() {
		t.Fatal("serving/drained receipt did not release")
	}
	_, clearedDB, clearedGate := reopenPaidServedPublisher(t, fresh, freshDB, s)
	if clearedGate.Closed() {
		t.Fatal("cleared served obligation reappeared after reopen")
	}
	path, err := clearedDB.PublicationJournalPath()
	if err != nil {
		t.Fatal(err)
	}
	audit, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	var attempts int
	if err = audit.QueryRow(`SELECT COUNT(*) FROM publication_attempts`).Scan(&attempts); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 {
		t.Fatalf("receipt-only retries minted new attempts: %d", attempts)
	}
	head, _, e := s.ReadHead(context.Background(), feedstore.Feed)
	if e != nil || head.Root != source.Root || head.Sequence != source.Sequence {
		t.Fatalf("drained retry republished %+v %v", head, e)
	}
}

func TestPaidServedMigrationRequiresExplicitExactOldSink(t *testing.T) {
	for _, binding := range []string{"", strings.Repeat("f", 64), strings.Repeat("a", 64)} {
		t.Run(binding, func(t *testing.T) {
			p, s, db, _ := storagePublisherFixture(t)
			p.UseSegmented = true
			if e := p.Publish(outboxBriefYAML("migration", "Migration")); e != nil {
				t.Fatal(e)
			}
			gate := paidadmission.New()
			WithPaidAdmission(gate)(p)
			paidLiveAck(t, p, s, true)
			oldSink := strings.Repeat("a", 64)
			now := time.Now().UTC()
			savedAdmissionHold(t, db, oldSink, now)
			p.admissionNow = func() time.Time { return now }
			if binding != "" {
				WithPaidAdmissionMigrationSink(binding)(p)
			}
			if e := p.InitializePaidAdmission(); e != nil {
				t.Fatal(e)
			}
			e := p.RetryPaidAdmission(context.Background())
			if binding == oldSink {
				if e != nil || gate.Closed() {
					t.Fatalf("exact reviewed migration failed %v", e)
				}
				return
			}
			if e == nil {
				t.Fatal("unreviewed cross-authority migration released")
			}
			assertAdmissionHeld(t, db, gate)
			if _, _, e = s.ReadHead(context.Background(), feedstore.Feed); e != feedstore.ErrNotFound {
				t.Fatalf("unreviewed migration committed: %v", e)
			}
			hold, token, e := db.LoadPaidAdmission()
			if e != nil || hold.Sink != oldSink || token != p.admissionState.token {
				t.Fatalf("lost current incident/token %+v %s %v", hold, token, e)
			}
		})
	}
}

func TestPaidServedProvenNoncommitReleasesOnlyIntroducedFence(t *testing.T) {
	for _, priorQuota := range []bool{false, true} {
		for _, restart := range []bool{false, true} {
			t.Run(fmt.Sprintf("priorQuota=%v/restart=%v", priorQuota, restart), func(t *testing.T) {
				p, s, db, _ := storagePublisherFixture(t)
				p.UseSegmented = true
				gate := paidadmission.New()
				WithPaidAdmission(gate)(p)
				now := time.Now().UTC()
				p.admissionNow = func() time.Time { return now }
				if priorQuota {
					savedAdmissionHold(t, db, p.paidAdmissionSink(), now)
				}
				if err := p.InitializePaidAdmission(); err != nil {
					t.Fatal(err)
				}
				if gate.Closed() != priorQuota {
					t.Fatal("incorrect initial admission")
				}
				p.admissionState.probe = true
				err := p.withAtomicPublication("maintenance", func() error {
					paidFeedCommit(t, s, "competing-writer")
					return putFixtureSelection(p, map[string]bool{"new": true})
				})
				p.admissionState.probe = false
				if !errors.Is(err, ErrPublicationConflict) {
					t.Fatalf("want proven conflict, got %v", err)
				}
				if a, err := db.UnresolvedPublicationAttempt("feed"); err != nil || a != nil {
					t.Fatalf("unresolved: %+v %v", a, err)
				}
				if rows, err := db.ListPublishOutbox(); err != nil || len(rows) != 0 {
					t.Fatalf("unexpected retained work: %+v %v", rows, err)
				}
				if _, owed, err := db.LoadPaidServedReceipts(); err != nil || len(owed) != 0 {
					t.Fatalf("unexpected owed receipts: %+v %v", owed, err)
				}
				if restart {
					p, db, gate = reopenPaidServedPublisher(t, p, db, s)
				}
				h, _, err := db.LoadPaidAdmission()
				if err != nil || h == nil {
					t.Fatalf("missing precommit fence: %+v %v", h, err)
				}
				now = h.RetryAt
				err = p.RetryPaidAdmission(context.Background())
				if priorQuota {
					if err == nil || !gate.Closed() {
						t.Fatalf("preexisting quota cleared by noncommit: %v", err)
					}
					assertAdmissionHeld(t, db, gate)
				} else {
					if err != nil || gate.Closed() {
						t.Fatalf("proven noncommit permanently held: %v", err)
					}
					h, _, err = db.LoadPaidAdmission()
					if err != nil || h != nil {
						t.Fatalf("introduced fence not drained: %+v %v", h, err)
					}
				}
			})
		}
	}
}
