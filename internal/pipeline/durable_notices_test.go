package pipeline

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

type noticeGate struct{ err error }

func (*noticeGate) Publish(string) error                                              { return nil }
func (*noticeGate) Flush() error                                                      { return nil }
func (*noticeGate) IsGCS() bool                                                       { return true }
func (*noticeGate) RecoverNoticeBindings(context.Context) error                       { return nil }
func (g *noticeGate) VerifyNoticeServed(context.Context, storage.NoticeBinding) error { return g.err }

func TestGCSNeverUsesLegacyL3Dispatch(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateDraft(&storage.Draft{ID: "draft", Status: storage.StatusApproved, BriefYAML: "id: test\nslug: test\ntitle: Test\nsummary: Original\n", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests++; w.WriteHeader(http.StatusAccepted) }))
	defer srv.Close()
	p := &Pipeline{db: db, publisher: &noticeGate{}, notifierURL: srv.URL, notifierToken: "secret", logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	p.maybeDispatchL3Update(context.Background(), "draft", "critical", "cisa-kev", "https://feed.example")
	if requests != 0 {
		t.Fatal("GCS source fell back to legacy best-effort POST")
	}
}

func TestStoredNoticeRequiresExactDurableAcceptance(t *testing.T) {
	body := []byte(`{"briefs":[{"event_id":"` + strings.Repeat("a", 64) + `","slug":"owed"}]}`)
	for _, tc := range []struct {
		name               string
		status             int
		reply              string
		accepted, conflict bool
	}{
		{"accepted", 200, `{"briefs":1,"queued":0,"overflow_flushed":0}`, true, false},
		{"partial", 503, `{"briefs":1,"queued":1,"overflow_flushed":0}`, false, false},
		{"empty", 200, ``, false, false}, {"empty-object", 200, `{}`, false, false}, {"wrong-count", 200, `{"briefs":2,"queued":0,"overflow_flushed":0}`, false, false},
		{"missing", 200, `{"briefs":1,"queued":0}`, false, false}, {"negative", 200, `{"briefs":1,"queued":-1,"overflow_flushed":0}`, false, false},
		{"null", 200, `{"briefs":1,"queued":null,"overflow_flushed":0}`, false, false}, {"duplicate", 200, `{"briefs":1,"queued":0,"queued":0,"overflow_flushed":0}`, false, false},
		{"unknown", 200, `{"briefs":1,"queued":0,"overflow_flushed":0,"extra":1}`, false, false}, {"trailing", 200, `{"briefs":1,"queued":0,"overflow_flushed":0}{}`, false, false},
		{"arbitrary-success", 202, `{"briefs":1,"queued":0,"overflow_flushed":0}`, false, false}, {"conflict", 409, ``, false, true}, {"too-large", 413, ``, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got, _ := io.ReadAll(r.Body)
				if string(got) != string(body) || r.Header.Get("Authorization") != "Bearer token" {
					t.Error("stored bytes or authorization changed")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.reply))
			}))
			defer srv.Close()
			err := postStoredNotice(context.Background(), srv.URL, "token", body)
			if (err == nil) != tc.accepted || errors.Is(err, errNoticeReceiverConflict) != tc.conflict {
				t.Fatalf("acceptance %v", err)
			}
		})
	}
}

func bindPipelineNotice(t *testing.T, db *storage.DB, id, revision string) storage.NoticeBinding {
	t.Helper()
	source := "title: " + revision
	draft, err := db.GetDraft(id)
	if err != nil {
		if err := db.CreateDraft(&storage.Draft{ID: id, Status: storage.StatusApproved, BriefYAML: "old", CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	} else {
		_ = draft
	}
	if err := db.RecordDraftUpdateWithPublication(id, source, storage.UpdateEvent{At: time.Now(), Level: "L3"}, "cisa-kev", false, &storage.NoticeUpdate{Source: "cisa-kev", Summary: "exploited"}); err != nil {
		t.Fatal(err)
	}
	intents, err := db.NoticeIntentsForRevision(id, source)
	if err != nil || len(intents) != 1 {
		t.Fatalf("intent %+v %v", intents, err)
	}
	a, err := db.BeginPublicationAttempt("feed", "attempt-"+id+"-"+revision, "publication", nil)
	if err != nil {
		t.Fatal(err)
	}
	b := storage.NoticeBinding{Intent: intents[0], BriefID: id, PublicPath: "site/content/briefs/owed.md", Ref: feedstore.Ref{SHA256: strings.Repeat("b", 64), Size: 100}, AttemptID: a.ID, PublicationFingerprint: a.Fingerprint, Body: []byte(`{"briefs": [{"event_id":"` + intents[0].EventID + `", "slug":"owed", "is_update":true}]}`)}
	if err := db.SealNoticeCandidate(a.ID, b); err != nil {
		t.Fatal(err)
	}
	plan, _ := json.Marshal(struct {
		Notices         []storage.NoticeBinding
		NoticeAuthority string
	}{[]storage.NoticeBinding{b}, "authority"})
	if err := db.SealPublicationAttempt(a.ID, plan, storage.NoticeHash(string(plan))); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkPublicationUnknown(a.ID); err != nil {
		t.Fatal(err)
	}
	receipt, _ := json.Marshal(feedstore.CommitOutcome{Status: "committed", Root: feedstore.Ref{SHA256: strings.Repeat("c", 64), Size: 100}, Sequence: 1})
	if err := db.ConfirmPublicationAttempt(a.ID, receipt); err != nil {
		t.Fatal(err)
	}
	if err := db.BindCommittedNotices(a.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.CompletePublicationAttempt(a.ID); err != nil {
		t.Fatal(err)
	}
	due, err := db.ListDueNotices(time.Now(), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range due {
		if n.Intent.EventID == b.Intent.EventID {
			return n.NoticeBinding
		}
	}
	t.Fatal("bound notice not due")
	return b
}
func durablePipelineFixture(t *testing.T) (*Pipeline, string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "state.db")
	db, err := storage.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.ConfigureNoticeCapture("authority")
	if err := db.SeedNoticeHistory(storage.NoticeBootstrap{Authority: "authority", Epoch: "epoch", BaselineSource: "reviewed", ManifestDigest: strings.Repeat("d", 64), Complete: true, Baseline: feedstore.Source{Root: feedstore.Ref{SHA256: strings.Repeat("e", 64), Size: 100}, Sequence: 1}}, nil); err != nil {
		t.Fatal(err)
	}
	return &Pipeline{db: db, publisher: &noticeGate{}, notifierMode: "gcs-durable", notifierAuthority: "authority", notifierManifest: strings.Repeat("d", 64), notifierToken: "token", logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, file
}
func TestDurableDrainRetriesExactBytesAcrossRestartAndAcceptsAtomically(t *testing.T) {
	p, file := durablePipelineFixture(t)
	b := bindPipelineNotice(t, p.db, "draft", "one")
	var bodies [][]byte
	status := http.StatusServiceUnavailable
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, raw)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"briefs":1,"queued":0,"overflow_flushed":0}`))
	}))
	defer srv.Close()
	p.notifierURL = srv.URL
	if err := p.DrainNotifications(context.Background()); err != nil {
		t.Fatal(err)
	}
	draft, _ := p.db.GetDraft("draft")
	if draft.LastL3Dispatch != nil {
		t.Fatal("503 stamped cooldown")
	}
	p.db.Close()
	reopened, err := storage.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reopened.ConfigureNoticeCapture("authority")
	p.db = reopened
	if err := p.db.ScheduleNoticeRetryExact(b, time.Now().Add(-time.Minute), "retry due"); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`CREATE TRIGGER fail_accept BEFORE UPDATE OF last_l3_dispatch ON drafts BEGIN SELECT RAISE(FAIL,'cooldown disk failure'); END`); err != nil {
		t.Fatal(err)
	}
	status = http.StatusOK
	if err := p.DrainNotifications(context.Background()); err == nil {
		t.Fatal("acceptance write failure hidden")
	}
	draft, _ = p.db.GetDraft("draft")
	if draft.LastL3Dispatch != nil {
		t.Fatal("acceptance/cooldown was not atomic")
	}
	if _, err := raw.Exec(`DROP TRIGGER fail_accept`); err != nil {
		t.Fatal(err)
	}
	if err := p.db.ScheduleNoticeRetryExact(b, time.Now().Add(-time.Minute), "retry due"); err != nil {
		t.Fatal(err)
	}
	if err := p.DrainNotifications(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 3 {
		t.Fatalf("requests %d", len(bodies))
	}
	for _, body := range bodies {
		if string(body) != string(b.Body) {
			t.Fatal("uncertain retry changed event bytes")
		}
	}
	draft, _ = p.db.GetDraft("draft")
	if draft.LastL3Dispatch == nil {
		t.Fatal("acceptance did not stamp cooldown")
	}
	_ = bindPipelineNotice(t, p.db, "draft", "two")
	if err := p.DrainNotifications(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 3 {
		t.Fatal("later L3 ignored accepted-event cooldown")
	}
}
func TestDurableDrainCaptureConflictAndCrossHandleLock(t *testing.T) {
	p, file := durablePipelineFixture(t)
	_ = bindPipelineNotice(t, p.db, "draft", "one")
	entered, release := make(chan struct{}), make(chan struct{})
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts++
		close(entered)
		<-release
		w.WriteHeader(http.StatusConflict)
	}))
	defer srv.Close()
	p.notifierURL = srv.URL
	p.notifierMode = "capture-only"
	if err := p.DrainNotifications(context.Background()); err != nil {
		t.Fatal(err)
	}
	if posts != 0 {
		t.Fatal("capture-only sent")
	}
	p.notifierMode = "gcs-durable"
	done := make(chan error, 1)
	go func() { done <- p.DrainNotifications(context.Background()) }()
	<-entered
	other, err := storage.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.ConfigureNoticeCapture("authority")
	second := &Pipeline{db: other, publisher: &noticeGate{}, notifierMode: p.notifierMode, notifierAuthority: p.notifierAuthority, notifierManifest: p.notifierManifest, notifierURL: p.notifierURL, notifierToken: p.notifierToken, logger: p.logger}
	if err := second.DrainNotifications(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A normal SQLite write succeeds while HTTP is blocked: no transaction spans it.
	if err := other.CreateDraft(&storage.Draft{ID: "other", Status: storage.StatusPending, BriefYAML: "other", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("permanent conflict did not surface: %v", err)
	}
	if err := p.DrainNotifications(context.Background()); err != nil {
		t.Fatal(err)
	}
	if posts != 1 {
		t.Fatal("concurrent or conflicted event resent")
	}
}

type qualifiedNoticeGate struct {
	noticeGate
	rejected bool
}

func (g *qualifiedNoticeGate) ValidatePublication(string) error {
	if g.rejected {
		return errors.New("publication held")
	}
	return nil
}
func (*qualifiedNoticeGate) PublicNotificationFields(string) (PublicNotificationFields, error) {
	return PublicNotificationFields{Slug: "public"}, nil
}
func TestL3CapturePreservesSourceCooldownLifecycleAndPublicationPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, source, state    string
		recent, rejected, want bool
	}{
		{name: "authoritative", source: "cisa-kev", want: true}, {name: "news-allowlist", source: "bleepingcomputer", want: true}, {name: "normalized", source: " CISA-KEV ", want: true},
		{name: "untrusted", source: "untrusted"}, {name: "cooldown", source: "cisa-kev", recent: true}, {name: "disputed", source: "cisa-kev", state: "disputed"}, {name: "retracted", source: "cisa-kev", state: "retracted"}, {name: "held", source: "cisa-kev", rejected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			draft := &storage.Draft{ID: "draft", Status: storage.StatusApproved}
			if tc.recent {
				now := time.Now()
				draft.LastL3Dispatch = &now
			}
			p := &Pipeline{publisher: &qualifiedNoticeGate{rejected: tc.rejected}}
			n := p.prepareL3Notice(draft, "claim_state: "+tc.state, "exploitation confirmed", tc.source)
			if (n != nil) != tc.want {
				t.Fatalf("qualification %+v", n)
			}
			if n != nil && (n.Summary != "exploitation confirmed" || n.Source != tc.source) {
				t.Fatal("originating evidence changed")
			}
		})
	}
}
func TestDurableDrainDropsSupersededPartialAndIsBoundedWithoutModels(t *testing.T) {
	t.Run("superseded partial", func(t *testing.T) {
		p, _ := durablePipelineFixture(t)
		b := bindPipelineNotice(t, p.db, "draft", "one")
		posts := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { posts++; w.WriteHeader(http.StatusServiceUnavailable) }))
		defer srv.Close()
		p.notifierURL = srv.URL
		if err := p.DrainNotifications(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := p.db.ScheduleNoticeRetryExact(b, time.Now().Add(-time.Minute), "due"); err != nil {
			t.Fatal(err)
		}
		p.publisher.(*noticeGate).err = storage.ErrNoticeSuperseded
		if err := p.DrainNotifications(context.Background()); err != nil {
			t.Fatal(err)
		}
		if posts != 1 {
			t.Fatal("superseded partial event resent")
		}
		due, err := p.db.ListDueNotices(time.Now(), 100)
		if err != nil || len(due) != 0 {
			t.Fatal("superseded event not terminal")
		}
	})
	t.Run("bounded and model-free", func(t *testing.T) {
		p, _ := durablePipelineFixture(t)
		for i := 0; i < 11; i++ {
			bindPipelineNotice(t, p.db, fmt.Sprintf("draft-%02d", i), "one")
		}
		posts := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			posts++
			_, _ = w.Write([]byte(`{"briefs":1,"queued":0,"overflow_flushed":0}`))
		}))
		defer srv.Close()
		p.notifierURL = srv.URL
		p.beforePaidWork = func(context.Context) error { t.Error("drain requested paid model work"); return errors.New("closed") }
		if err := p.DrainNotifications(context.Background()); err != nil {
			t.Fatal(err)
		}
		if posts != 10 {
			t.Fatalf("unbounded drain: %d", posts)
		}
		if err := p.DrainNotifications(context.Background()); err != nil {
			t.Fatal(err)
		}
		if posts != 11 {
			t.Fatalf("idle drain lost retained event: %d", posts)
		}
	})
}

func TestOriginalL3AdoptionQualificationCannotBeReconstructedFromCurrentFlags(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	for _, failure := range []string{"valid", "untrusted", "no-transition", "cooldown", "retracted", "old-kev", "missing-original"} {
		t.Run(failure, func(t *testing.T) {
			q := &storage.NoticeL3Qualification{Source: "cisa-kev", Summary: "exploited:true", Route: "merge", BeforeYAML: "severity: high\nexploited: false\n", QualifiedAt: now, PublicationValidated: true, Cooldown: 6 * time.Hour}
			a := storage.NoticeAdoption{Kind: "l3", SourceYAML: "severity: high\nexploited: true\n", L3: q}
			switch failure {
			case "untrusted":
				q.Source = "untrusted"
			case "no-transition":
				q.BeforeYAML = a.SourceYAML
			case "cooldown":
				at := now.Add(-time.Hour)
				q.LastAcceptedAt = &at
			case "retracted":
				a.SourceYAML += "claim_state: retracted\n"
			case "old-kev":
				q.Route = "kev-reconcile"
				q.NotifyWithin = KEVNotifyWithin
				q.KEVListings = map[string]string{"CVE-2026-1234": "2026-01-01"}
				a.SourceYAML += "cves:\n  - id: CVE-2026-1234\n    kev: true\n"
			case "missing-original":
				q.BeforeYAML = ""
			}
			err := ValidateNoticeAdoptionQualification(a)
			if (err == nil) != (failure == "valid") {
				t.Fatalf("original qualification %s: %v", failure, err)
			}
		})
	}
}

func TestDurableDrainTimeoutRetainsExactEventForRetry(t *testing.T) {
	p, _ := durablePipelineFixture(t)
	b := bindPipelineNotice(t, p.db, "draft", "one")
	entered, release := make(chan struct{}), make(chan struct{})
	var posts atomic.Int32
	var mu sync.Mutex
	var bodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, body)
		mu.Unlock()
		if posts.Add(1) == 1 {
			close(entered)
			<-release
		}
		_, _ = w.Write([]byte(`{"briefs":1,"queued":0,"overflow_flushed":0}`))
	}))
	defer srv.Close()
	p.notifierURL = srv.URL
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.DrainNotifications(ctx) }()
	<-entered
	if err := <-done; err != nil && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	close(release)
	draft, _ := p.db.GetDraft("draft")
	if draft.LastL3Dispatch != nil {
		t.Fatal("uncertain HTTP stamped cooldown")
	}
	if err := p.db.ScheduleNoticeRetryExact(b, time.Now().Add(-time.Minute), "retry due"); err != nil {
		t.Fatal(err)
	}
	if err := p.DrainNotifications(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 2 || string(bodies[0]) != string(b.Body) || string(bodies[1]) != string(b.Body) {
		t.Fatal("timeout retry changed stable event bytes")
	}
}
