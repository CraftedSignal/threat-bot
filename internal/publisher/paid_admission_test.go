package publisher

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

const repositoryQuotaBody = `{"message":"Repository is above its size quota.","status":"403"}`

func admissionGitFixture(t *testing.T) (*fakeFeedRepo, *Publisher, *storage.DB, *paidadmission.Gate) {
	t.Helper()
	repo, p := newFakeFeedRepo(t)
	db := outboxTestDB(t)
	WithOutbox(db)(p)
	gate := paidadmission.New()
	WithPaidAdmission(gate)(p)
	p.UseSegmented = true
	repo.putJSON(t, manifestPath, &SegmentManifest{Version: "v1"})
	return repo, p, db, gate
}
func savedAdmissionHold(t *testing.T, db *storage.DB, sink string, now time.Time) string {
	t.Helper()
	token, err := db.SavePaidAdmission(paidadmission.Hold{Version: 1, Sink: sink, Since: now.Add(-time.Hour), RetryAt: now, Failures: 1}, "")
	if err != nil {
		t.Fatal(err)
	}
	return token
}
func assertAdmissionHeld(t *testing.T, db *storage.DB, gate *paidadmission.Gate) {
	t.Helper()
	hold, token, err := db.LoadPaidAdmission()
	if err != nil || hold == nil || token == "" || !gate.Closed() {
		t.Fatalf("hold lost/open: %+v token=%q closed=%v err=%v", hold, token, gate.Closed(), err)
	}
}
func TestRepositorySizeQuotaClassification(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   bool
	}{
		{403, repositoryQuotaBody, true}, {403, `{"message":"  Repository is above its size quota.  "}`, true},
		{403, `{"message":"Repository is above its size quota.","status":403}`, true},
		{422, repositoryQuotaBody, false}, {403, `{"message":"permission denied","status":"403"}`, false},
		{403, `{"message":"Repository is above its size quota.","status":"422"}`, false},
		{403, `{"message":"Repository is above its size quota.","status":null}`, false},
		{403, "Repository is above its size quota.", false},
	} {
		t.Run(fmt.Sprintf("%d/%s", tc.status, tc.body), func(t *testing.T) {
			err := fmt.Errorf("outer: %w", &githubAPIError{status: tc.status, body: tc.body})
			if got := isRepositorySizeQuota(err); got != tc.want {
				t.Fatalf("classified=%v want=%v", got, tc.want)
			}
		})
	}
	if isRepositorySizeQuota(errors.New(repositoryQuotaBody)) {
		t.Fatal("untyped message matched quota")
	}
}
func TestRepositorySizeQuotaPersistsAdmissionHold(t *testing.T) {
	for _, contents := range []bool{false, true} {
		t.Run(fmt.Sprint(contents), func(t *testing.T) {
			repo, p, db, gate := admissionGitFixture(t)
			interceptPublicationAPI(t, repo, p, func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method == http.MethodPost || r.Method == http.MethodPut {
					w.WriteHeader(403)
					fmt.Fprint(w, repositoryQuotaBody)
					return true
				}
				return false
			})
			if err := p.InitializePaidAdmission(); err != nil || gate.Closed() {
				t.Fatalf("empty bootstrap: %v", err)
			}
			var err error
			if contents {
				err = p.putJSONFile("output/maintenance.json", map[string]bool{"maintenance": true}, "", "maintenance")
			} else {
				err = p.withAtomicPublication("maintenance", func() error {
					return p.putJSONFile("output/maintenance.json", map[string]bool{"maintenance": true}, "", "maintenance")
				})
			}
			if err == nil {
				t.Fatal("quota failure hidden")
			}
			assertAdmissionHeld(t, db, gate)
			rows, e := db.ListPublishOutbox()
			if e != nil || len(rows) != 0 {
				t.Fatal("maintenance quota invented data row")
			}
		})
	}
}
func TestOther403AndEditorialRejectionDoNotCreateQuotaHold(t *testing.T) {
	repo, p, db, gate := admissionGitFixture(t)
	interceptPublicationAPI(t, repo, p, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPost {
			w.WriteHeader(403)
			fmt.Fprint(w, `{"message":"permission denied"}`)
			return true
		}
		return false
	})
	if err := p.InitializePaidAdmission(); err != nil {
		t.Fatal(err)
	}
	if err := p.withAtomicPublication("denied", func() error { return p.putJSONFile("output/example.json", map[string]bool{"new": true}, "", "") }); err == nil {
		t.Fatal("403 hidden")
	}
	if err := p.Publish("malformed: ["); err == nil {
		t.Fatal("editorial rejection absent")
	}
	if hold, _, err := db.LoadPaidAdmission(); err != nil || hold != nil || gate.Closed() {
		t.Fatalf("unrelated error created quota hold: %+v %v", hold, err)
	}
}
func TestNoopFlushCannotReleaseQuotaHold(t *testing.T) {
	_, p, db, gate := admissionGitFixture(t)
	now := time.Now().UTC()
	savedAdmissionHold(t, db, strings.Repeat("a", 64), now)
	p.admissionNow = func() time.Time { return now }
	if err := p.InitializePaidAdmission(); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); !errors.Is(err, paidadmission.ErrDeferred) {
		t.Fatalf("held normal flush: %v", err)
	}
	_ = p.RetryPaidAdmission(context.Background())
	assertAdmissionHeld(t, db, gate)
}
func TestGitVerifiedRefAndOutboxDrainReleaseHold(t *testing.T) {
	for _, newer := range []bool{false, true} {
		t.Run(fmt.Sprint(newer), func(t *testing.T) {
			repo, p, db, gate := admissionGitFixture(t)
			var blocked atomic.Bool
			blocked.Store(true)
			interceptPublicationAPI(t, repo, p, func(w http.ResponseWriter, r *http.Request) bool {
				if blocked.Load() && strings.HasSuffix(r.URL.Path, "/git/blobs") {
					w.WriteHeader(403)
					fmt.Fprint(w, repositoryQuotaBody)
					return true
				}
				if !blocked.Load() && newer && r.Method == http.MethodPatch {
					if _, err := db.UpsertPublishOutbox("brief", storage.OutboxKindBrief, outboxBriefYAML("brief", "newer")); err != nil {
						t.Error(err)
					}
				}
				return false
			})
			now := time.Now().UTC()
			p.admissionNow = func() time.Time { return now }
			if err := p.InitializePaidAdmission(); err != nil {
				t.Fatal(err)
			}
			if err := p.Publish(outboxBriefYAML("brief", "first")); err != nil {
				t.Fatal(err)
			}
			if err := p.Flush(); err == nil {
				t.Fatal("quota absent")
			}
			assertAdmissionHeld(t, db, gate)
			hold, _, _ := db.LoadPaidAdmission()
			now = hold.RetryAt
			blocked.Store(false)
			err := p.RetryPaidAdmission(context.Background())
			if newer {
				assertAdmissionHeld(t, db, gate)
				if err == nil {
					t.Fatal("undrained work reported released")
				}
				rows, _ := db.ListPublishOutbox()
				if len(rows) != 1 || !strings.Contains(rows[0].Payload, "newer") {
					t.Fatal("newer row lost")
				}
				// A later editorial cleanup cannot reuse the previous ref
				// proof that failed the drain check.
				if _, err := db.UpsertPublishOutbox("brief", storage.OutboxKindBrief, "malformed: ["); err != nil {
					t.Fatal(err)
				}
				hold, _, _ := db.LoadPaidAdmission()
				now = hold.RetryAt
				_ = p.RetryPaidAdmission(context.Background())
				assertAdmissionHeld(t, db, gate)

			} else {
				if err != nil {
					t.Fatal(err)
				}
				if hold, _, err := db.LoadPaidAdmission(); err != nil || hold != nil || gate.Closed() {
					t.Fatalf("verified commit/drain did not release: %+v %v", hold, err)
				}
			}
			if repo.refUpdates != 1 {
				t.Fatalf("actual commits=%d", repo.refUpdates)
			}
		})
	}
}
func TestGitVerifiedRefMismatchCannotReleaseHold(t *testing.T) {
	repo, p, db, gate := admissionGitFixture(t)
	var blocked atomic.Bool
	blocked.Store(true)
	interceptPublicationAPI(t, repo, p, func(w http.ResponseWriter, r *http.Request) bool {
		if blocked.Load() && strings.HasSuffix(r.URL.Path, "/git/blobs") {
			w.WriteHeader(403)
			fmt.Fprint(w, repositoryQuotaBody)
			return true
		}
		if !blocked.Load() && r.Method == http.MethodPatch {
			fmt.Fprint(w, `{"object":{"sha":"unrelated"}}`)
			return true
		}
		return false
	})
	now := time.Now().UTC()
	p.admissionNow = func() time.Time { return now }
	if err := p.InitializePaidAdmission(); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(outboxBriefYAML("brief", "first")); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()
	hold, _, err := db.LoadPaidAdmission()
	if err != nil || hold == nil {
		t.Fatalf("fixture no hold: %v", err)
	}
	now = hold.RetryAt
	blocked.Store(false)
	if err := p.RetryPaidAdmission(context.Background()); err == nil {
		t.Fatal("unverified ref accepted")
	}
	assertAdmissionHeld(t, db, gate)
	rows, _ := db.ListPublishOutbox()
	if len(rows) != 1 {
		t.Fatal("unverified commit acknowledged row")
	}
}
func TestControlRowSurvivesRestoreAndCleanup(t *testing.T) {
	_, p, db, gate := admissionGitFixture(t)
	now := time.Now().UTC()
	token := savedAdmissionHold(t, db, strings.Repeat("a", 64), now)
	p.admissionNow = func() time.Time { return now }
	if _, err := db.UpsertPublishOutbox("bad", storage.OutboxKindBrief, "malformed: ["); err != nil {
		t.Fatal(err)
	}
	if err := p.InitializePaidAdmission(); err != nil {
		t.Fatal(err)
	}
	_ = p.RetryPaidAdmission(context.Background())
	assertAdmissionHeld(t, db, gate)
	if rows, err := db.ListPublishOutbox(); err != nil || len(rows) != 0 {
		t.Fatalf("editorially rejected data retained/leaked: %+v %v", rows, err)
	}
	_, current, _ := db.LoadPaidAdmission()
	if current == "" || token == "" {
		t.Fatal("control cleanup lost marker")
	}
}
func TestPaidAdmissionRetryBackoffAndRestart(t *testing.T) {
	repo, p, db, gate := admissionGitFixture(t)
	var requests atomic.Int32
	interceptPublicationAPI(t, repo, p, func(w http.ResponseWriter, r *http.Request) bool {
		requests.Add(1)
		if strings.HasSuffix(r.URL.Path, "/git/blobs") {
			w.WriteHeader(403)
			fmt.Fprint(w, repositoryQuotaBody)
			return true
		}
		return false
	})
	now := time.Now().UTC()
	p.admissionNow = func() time.Time { return now }
	if err := p.InitializePaidAdmission(); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(outboxBriefYAML("brief", "queued")); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()
	for i, delay := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute} {
		hold, _, err := db.LoadPaidAdmission()
		if err != nil || hold == nil {
			t.Fatalf("no durable hold: %v", err)
		}
		if hold.Failures != uint32(i+1) || hold.RetryAt.Sub(now) != delay {
			t.Fatalf("failure%d hold=%+v expected delay%s", i+1, hold, delay)
		}
		before := requests.Load()
		if err = p.RetryPaidAdmission(context.Background()); !errors.Is(err, paidadmission.ErrDeferred) || requests.Load() != before {
			t.Fatal("publication HTTP before durable due time")
		}
		now = hold.RetryAt
		_ = p.RetryPaidAdmission(context.Background())
		assertAdmissionHeld(t, db, gate)
	}
	path, err := db.PublicationJournalPath()
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	freshDB, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer freshDB.Close()
	freshGate := paidadmission.New()
	fresh := New(p.repoSlug, p.publicKey, p.tokenFn, p.logger, WithOutbox(freshDB), WithPaidAdmission(freshGate))
	fresh.apiURL = p.apiURL
	fresh.UseSegmented = true
	fresh.admissionNow = func() time.Time { return now }
	if err = fresh.InitializePaidAdmission(); err != nil {
		t.Fatal(err)
	}
	before := requests.Load()
	_ = fresh.RetryPaidAdmission(context.Background())
	if requests.Load() != before {
		t.Fatal("restart discarded retry deadline")
	}
	assertAdmissionHeld(t, freshDB, freshGate)
}
func TestGCSMatchingReceiptCompletionAndDrainReleaseHold(t *testing.T) {
	p, s, db, _ := storagePublisherFixture(t)
	p.UseSegmented = true
	if err := p.PublishDraft(outboxBriefYAML("gcs-paid", "GCS paid"), "draft", "claim"); err != nil {
		t.Fatal(err)
	}
	complete := false
	p.draftPublished = func(DraftPublication) error {
		if !complete {
			return errors.New("completion unavailable")
		}
		return nil
	}
	now := time.Now().UTC()
	savedAdmissionHold(t, db, strings.Repeat("a", 64), now)
	gate := paidadmission.New()
	WithPaidAdmission(gate)(p)
	WithPaidAdmissionMigrationSink(strings.Repeat("a", 64))(p)
	paidLiveAck(t, p, s, true)
	p.admissionNow = func() time.Time { return now }
	if err := p.InitializePaidAdmission(); err != nil {
		t.Fatal(err)
	}
	if err := p.RetryPaidAdmission(context.Background()); err == nil {
		t.Fatal("incomplete callback hidden")
	}
	assertAdmissionHeld(t, db, gate)
	before, _, err := s.ReadHead(context.Background(), feedstore.Feed)
	if err != nil {
		t.Fatal(err)
	}
	hold, _, _ := db.LoadPaidAdmission()
	now = hold.RetryAt
	complete = true
	if err = p.RetryPaidAdmission(context.Background()); err != nil {
		t.Fatal(err)
	}
	if hold, _, err := db.LoadPaidAdmission(); err != nil || hold != nil || gate.Closed() {
		t.Fatalf("matching recovered receipt did not release: %+v %v", hold, err)
	}
	after, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	if before.Root != after.Root || before.Sequence != after.Sequence {
		t.Fatal("receipt recovery republished content")
	}
}
func TestGCSUnknownOrOldReceiptCannotReleaseHold(t *testing.T) {
	t.Run("unknown-and-authority", func(t *testing.T) {
		p, original, db, endpoint := storagePublisherFixture(t)
		p.UseSegmented = true
		p.feedStore = feedstoreWithFailedCAS(t, endpoint)
		if err := p.Publish(outboxBriefYAML("unknown", "Unknown")); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		savedAdmissionHold(t, db, strings.Repeat("a", 64), now)
		gate := paidadmission.New()
		WithPaidAdmission(gate)(p)
		WithPaidAdmissionMigrationSink(strings.Repeat("a", 64))(p)
		paidLiveAck(t, p, original, true)
		goodSite := p.settings.SiteURL
		p.admissionNow = func() time.Time { return now }
		if err := p.InitializePaidAdmission(); err != nil {
			t.Fatal(err)
		}
		if err := p.RetryPaidAdmission(context.Background()); err == nil {
			t.Fatal("unknown outcome released")
		}
		assertAdmissionHeld(t, db, gate)
		a, err := db.UnresolvedPublicationAttempt("feed")
		if err != nil || a == nil || a.State != "unknown" {
			t.Fatalf("unknown not retained: %+v %v", a, err)
		}
		hold, _, _ := db.LoadPaidAdmission()
		now = hold.RetryAt
		p.settings.SiteURL = "https://wrong.example.org"
		if err = p.RetryPaidAdmission(context.Background()); err == nil {
			t.Fatal("wrong authority accepted")
		}
		assertAdmissionHeld(t, db, gate)
		p.settings.SiteURL = goodSite
		p.feedStore = original
		hold, _, _ = db.LoadPaidAdmission()
		now = hold.RetryAt
		if err = p.RetryPaidAdmission(context.Background()); err != nil {
			t.Fatal(err)
		}
		if gate.Closed() {
			t.Fatal("exact unknown Resume and drain failed to release")
		}
	})
	t.Run("unrelated-complete", func(t *testing.T) {
		p, _, db, _ := storagePublisherFixture(t)
		p.UseSegmented = true
		if err := p.Publish(outboxBriefYAML("old", "Old")); err != nil {
			t.Fatal(err)
		}
		if err := p.Flush(); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		savedAdmissionHold(t, db, strings.Repeat("a", 64), now)
		gate := paidadmission.New()
		WithPaidAdmission(gate)(p)
		WithPaidAdmissionMigrationSink(strings.Repeat("a", 64))(p)
		p.admissionNow = func() time.Time { return now }
		if err := p.InitializePaidAdmission(); err != nil {
			t.Fatal(err)
		}
		_ = p.RetryPaidAdmission(context.Background())
		assertAdmissionHeld(t, db, gate)
	})
}
func TestGCSWrongReceiptCannotReleaseHold(t *testing.T) {
	for _, field := range []string{"receipt", "digest", "attempt"} {
		t.Run(field, func(t *testing.T) {
			p, s, db, _ := storagePublisherFixture(t)
			p.UseSegmented = true
			if err := p.Publish(outboxBriefYAML("old", "Old")); err != nil {
				t.Fatal(err)
			}
			if err := p.Flush(); err != nil {
				t.Fatal(err)
			}
			old, _, err := s.ReadHead(context.Background(), feedstore.Feed)
			if err != nil {
				t.Fatal(err)
			}
			if err = p.PublishDraft(outboxBriefYAML("new", "New"), "draft-new", ""); err != nil {
				t.Fatal(err)
			}
			p.draftPublished = func(DraftPublication) error { return errors.New("incomplete") }
			now := time.Now().UTC()
			savedAdmissionHold(t, db, strings.Repeat("a", 64), now)
			gate := paidadmission.New()
			WithPaidAdmission(gate)(p)
			WithPaidAdmissionMigrationSink(strings.Repeat("a", 64))(p)
			p.admissionNow = func() time.Time { return now }
			if err = p.InitializePaidAdmission(); err != nil {
				t.Fatal(err)
			}
			_ = p.RetryPaidAdmission(context.Background())
			assertAdmissionHeld(t, db, gate)
			a, err := db.UnresolvedPublicationAttempt("feed")
			if err != nil || a == nil || a.State != "committed" {
				t.Fatalf("fixture has no current receipt: %+v %v", a, err)
			}
			path, err := db.PublicationJournalPath()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			switch field {
			case "receipt":
				wrong, _ := json.Marshal(feedstore.CommitOutcome{Status: "committed", Root: old.Root, Sequence: old.Sequence})
				_, err = raw.Exec(`UPDATE publication_attempts SET receipt=? WHERE id=?`, wrong, a.ID)
			case "digest":
				_, err = raw.Exec(`UPDATE publication_attempts SET digest=? WHERE id=?`, strings.Repeat("b", 64), a.ID)
			case "attempt":
				_, err = raw.Exec(`UPDATE publication_attempts SET id='different-operation' WHERE id=?`, a.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			hold, _, _ := db.LoadPaidAdmission()
			now = hold.RetryAt
			p.draftPublished = func(DraftPublication) error { return nil }
			if err = p.RetryPaidAdmission(context.Background()); err == nil {
				t.Fatal("unrelated receipt accepted")
			}
			assertAdmissionHeld(t, db, gate)
			rows, _ := db.ListPublishOutbox()
			if len(rows) != 1 {
				t.Fatal("wrong receipt acknowledged current work")
			}
		})
	}
}

func TestControlRowSurvivesRestoreFromLegacyAdapter(t *testing.T) {
	db := outboxTestDB(t)
	_, p := newFakeFeedRepo(t)
	WithOutbox(db)(p)
	savedAdmissionHold(t, db, strings.Repeat("a", 64), time.Now().UTC())
	adapter := &admissionLeakingOutbox{OutboxStore: db}
	p.outbox = adapter
	n, err := p.RestoreOutbox()
	if err != nil || n != 0 {
		t.Fatalf("reserved control restored: n=%d err=%v", n, err)
	}
	if adapter.cleanup != 0 {
		t.Fatal("control classified as corrupt publication and sent to cleanup")
	}
	if len(p.outboxSnapshot()) != 0 || len(p.pending) != 0 || len(p.pendingDigests) != 0 {
		t.Fatal("control entered publication snapshots")
	}
	if hold, _, err := db.LoadPaidAdmission(); err != nil || hold == nil {
		t.Fatal("control lost")
	}
}

type admissionLeakingOutbox struct {
	OutboxStore
	cleanup int
}

func (s *admissionLeakingOutbox) ListPublishOutbox() ([]storage.OutboxRow, error) {
	return []storage.OutboxRow{{ID: "control:paid-admission:v1", Kind: "brief", Payload: "{}", Seq: 1}, {ID: "wrong-id", Kind: "paid_admission", Payload: "{}", Seq: 2}}, nil
}
func (s *admissionLeakingOutbox) DeletePublishOutboxIfSeq(id string, seq int64) error {
	s.cleanup++
	return s.OutboxStore.DeletePublishOutboxIfSeq(id, seq)
}

func TestRepositorySizeQuotaReadFailureRemainsKnownInProcess(t *testing.T) {
	repo, p, db, gate := admissionGitFixture(t)
	interceptPublicationAPI(t, repo, p, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPost {
			w.WriteHeader(403)
			fmt.Fprint(w, repositoryQuotaBody)
			return true
		}
		return false
	})
	now := time.Now().UTC()
	p.admissionNow = func() time.Time { return now }
	if err := p.InitializePaidAdmission(); err != nil {
		t.Fatal(err)
	}
	path, err := db.PublicationJournalPath()
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	if err = p.gitJSON(context.Background(), http.MethodPost, "git/blobs", map[string]string{"content": "AA=="}, nil, nil); err == nil {
		t.Fatal("quota/database error hidden")
	}
	if !gate.Closed() {
		t.Fatal("persistence read error left gate open")
	}
	fresh, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	p.journal = fresh
	p.outbox = fresh
	_ = p.RetryPaidAdmission(context.Background())
	assertAdmissionHeld(t, fresh, gate)
}

func TestControlRowExcludedFromGCSFrozenInputs(t *testing.T) {
	p, _, db, _ := storagePublisherFixture(t)
	savedAdmissionHold(t, db, strings.Repeat("a", 64), time.Now().UTC())
	p.outboxSeq = map[string]int64{"control:paid-admission:v1": 1}
	p.outboxRows = map[string]storage.OutboxRow{"control:paid-admission:v1": {ID: "control:paid-admission:v1", Kind: "paid_admission", Payload: "{}", Seq: 1}}
	p.captureOutbox = true
	if err := p.withAtomicPublication("data only", func() error { return putFixtureSelection(p, map[string]bool{"valid": true}) }); err != nil {
		t.Fatalf("reserved control prevented publication of data-only selection: %v", err)
	}
	if hold, _, err := db.LoadPaidAdmission(); err != nil || hold == nil {
		t.Fatal("control consumed with frozen inputs")
	}
	path, err := db.PublicationJournalPath()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var frozen string
	if err = raw.QueryRow(`SELECT frozen_rows FROM publication_attempts WHERE state='complete'`).Scan(&frozen); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(frozen, "paid-admission") || strings.Contains(frozen, "paid_admission") {
		t.Fatal("control entered frozen input journal")
	}
}
