package publisher

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type publicationObject struct {
	b   []byte
	gen int64
}
type publicationGCS struct {
	mu      sync.Mutex
	objects map[string]publicationObject
	next    int64
}

func (m *publicationGCS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.objects == nil {
		m.objects = map[string]publicationObject{}
	}
	if r.Method == "POST" {
		name := r.URL.Query().Get("name")
		old := m.objects[name]
		want, _ := strconv.ParseInt(r.URL.Query().Get("ifGenerationMatch"), 10, 64)
		if old.gen != want {
			w.WriteHeader(412)
			return
		}
		b, _ := io.ReadAll(r.Body)
		m.next++
		m.objects[name] = publicationObject{b, m.next}
		fmt.Fprintf(w, `{"generation":"%d"}`, m.next)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/storage/v1/b/test/o/")
	o, ok := m.objects[name]
	if !ok {
		w.WriteHeader(404)
		return
	}
	if r.URL.Query().Get("alt") == "media" {
		if r.URL.Query().Get("generation") != strconv.FormatInt(o.gen, 10) {
			w.WriteHeader(404)
			return
		}
		w.Write(o.b)
		return
	}
	fmt.Fprintf(w, `{"generation":"%d"}`, o.gen)
}
func storagePublisherFixture(t *testing.T) (*Publisher, *feedstore.Store, *storage.DB, string) {
	t.Helper()
	srv := httptest.NewServer(&publicationGCS{})
	t.Cleanup(srv.Close)
	store, err := feedstore.NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(filepath.Join(t.TempDir(), "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	p := New("", strings.Repeat("a", 64), nil, slog.New(slog.NewTextHandler(io.Discard, nil)), WithBackend("gcs"), WithPublicationJournal(db), WithOutbox(db), WithPublicationSettings(PublicationSettings{ObjectBucket: "test", SiteURL: "https://example.org"}))
	p.feedStore = store
	p.client = &http.Client{Transport: rejectGitTransport{t}}
	return p, store, db, srv.URL
}

type rejectGitTransport struct{ t *testing.T }

func (r rejectGitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.t.Errorf("unexpected Git HTTP: %s", req.URL)
	return nil, fmt.Errorf("Git forbidden")
}
func TestStorageTransactionCompletePinnedNestedOverlay(t *testing.T) {
	p, s, _, _ := storagePublisherFixture(t)
	ctx := context.Background()
	envelope, _ := EncryptSegment(&SegmentContent{}, "1", "2026-12-12T00:00:00Z", p.publicKey)
	raw, _ := json.Marshal(envelope)
	old, err := s.Commit(ctx, feedstore.Feed, nil, 0, feedstore.Operation{ID: "seed", PayloadSHA256: strings.Repeat("a", 64)}, nil, []feedstore.Change{{Path: "output/briefs/2025.json", Data: raw, Kind: "encrypted-envelope", MediaType: "application/json"}, {Path: "site/static/stix/releases/sha256-" + strings.Repeat("a", 64) + ".json", Data: []byte(`{}`), Kind: "public-stix", MediaType: "application/json"}})
	if err != nil {
		t.Fatal(err)
	}
	err = p.withAtomicPublication("update", func() error {
		b, id, e := p.fetchJSONFile("output/briefs/2025.json")
		if e != nil || string(b) != string(raw) || id == "" {
			t.Fatalf("read %q %s %v", b, id, e)
		}
		// Another writer moves the live head after this transaction pinned its read set.
		h, g, e := s.ReadHead(ctx, feedstore.Feed)
		if e != nil {
			t.Fatal(e)
		}
		_, e = s.Commit(ctx, feedstore.Feed, &h, g, feedstore.Operation{ID: "concurrent", PayloadSHA256: strings.Repeat("b", 64)}, nil, []feedstore.Change{{Path: manifestPath, Data: []byte(`{"live":true}`), Kind: "feed-metadata", MediaType: "application/json"}})
		if e != nil {
			t.Fatal(e)
		}
		b, _, e = p.fetchJSONFile(manifestPath)
		if e != nil || b != nil {
			t.Fatalf("read escaped pinned root: %s %v", b, e)
		}
		return p.withAtomicPublication("nested", func() error { return putFixtureSelection(p, map[string]bool{"new": true}) })
	})
	if !errors.Is(err, ErrPublicationConflict) {
		t.Fatalf("expected caller observed head conflict: %v", err)
	}
	if err = p.withAtomicPublication("retry", func() error {
		if _, e := p.stageGitFile("output/briefs/2025.json", raw); e != nil {
			return e
		}
		if e := putFixtureSelection(p, map[string]bool{"new": true}); e != nil {
			return e
		}
		b, _, e := p.fetchJSONFile(manifestPath)
		if e != nil || !bytes.Contains(b, []byte(`"new":true`)) {
			t.Fatalf("staged overlay: %s %v", b, e)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h, _, _ := s.ReadHead(ctx, feedstore.Feed)
	tree, err := s.Walk(ctx, feedstore.Feed, h.Root, 100)
	if err != nil || len(tree) != 3 {
		t.Fatalf("complete tree %+v %v", tree, err)
	}
	seed, _ := s.Lookup(ctx, feedstore.Feed, old.Root, "output/briefs/2025.json")
	if tree["output/briefs/2025.json"] != seed {
		t.Fatal("unchanged ciphertext reference changed")
	}
}
func TestStorageTransactionFailsClosedAndRetainsHistoricalSTIX(t *testing.T) {
	p, s, _, _ := storagePublisherFixture(t)
	if err := p.putJSONFile(manifestPath, map[string]int{"x": 1}, "", ""); err == nil {
		t.Fatal("standalone GCS write allowed")
	}
	release := "site/static/stix/releases/sha256-" + strings.Repeat("a", 64) + ".json"
	if err := p.withAtomicPublication("first", func() error {
		_, err := p.stageGitFile(release, []byte(`{}`))
		if err != nil {
			return err
		}
		return putFixtureSelection(p, nil)
	}); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func() error{func() error { _, err := p.stageGitFile(release, []byte(`{"changed":true}`)); return err }, func() error { return p.stageGitDelete(release) }, func() error { _, err := p.stageGitFile("internal/raw.json", []byte(`{}`)); return err }} {
		if err := p.withAtomicPublication("invalid", mutate); err == nil {
			t.Fatal("unsafe mutation accepted")
		}
	}
	if err := p.withAtomicPublication("prune", func() error { return p.removeUnreferencedSTIXReleases(nil) }); err != nil {
		t.Fatal(err)
	}
	h, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	if _, err := s.Lookup(context.Background(), feedstore.Feed, h.Root, release); err != nil {
		t.Fatal("historical release lost", err)
	}
}
func TestStoragePreparationCrashAllowsLaterWork(t *testing.T) {
	p, s, db, _ := storagePublisherFixture(t)
	_, err := db.BeginPublicationAttempt("feed", "crashed", p.storageFingerprint(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.RecoverPublication(); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.ReadHead(context.Background(), feedstore.Feed); !errors.Is(err, feedstore.ErrNotFound) {
		t.Fatalf("preparation moved head: %v", err)
	}
	if err = p.withAtomicPublication("later", func() error { return putFixtureSelection(p, map[string]bool{"ok": true}) }); err != nil {
		t.Fatal(err)
	}
	a, err := db.UnresolvedPublicationAttempt("feed")
	if err != nil || a != nil {
		t.Fatalf("unresolved %+v %v", a, err)
	}
}
func TestStorageUnknownResumeExactCandidate(t *testing.T) {
	p, s, db, endpoint := storagePublisherFixture(t)
	ctx := context.Background()
	a, err := db.BeginPublicationAttempt("feed", "uncertain", p.storageFingerprint(), nil)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := s.Stage(ctx, feedstore.Feed, "feed-metadata", "application/json", strings.NewReader(`{"sealed":true}`))
	if err != nil {
		t.Fatal(err)
	}
	plan := storagePlan{Changes: []feedstore.Change{{Path: manifestPath, Entry: &entry}}}
	raw, _ := json.Marshal(plan)
	digest := ComputeChecksum(raw)
	if err = db.SealPublicationAttempt(a.ID, raw, digest); err != nil {
		t.Fatal(err)
	}
	if err = db.MarkPublicationUnknown(a.ID); err != nil {
		t.Fatal(err)
	}
	// A real immutable fence exists but CAS is prevented once at the HTTP boundary.
	original := s
	p.feedStore = feedstoreWithFailedCAS(t, endpoint)
	op := feedstore.Operation{ID: a.ID, PayloadSHA256: digest}
	if _, err = p.feedStore.Commit(ctx, feedstore.Feed, nil, 0, op, nil, plan.Changes); !errors.Is(err, feedstore.ErrUnknown) {
		t.Fatalf("expected uncertain fenced call: %v", err)
	}
	p.feedStore = original
	if err = p.RecoverPublication(); err != nil {
		t.Fatal(err)
	}
	h, _, err := s.ReadHead(ctx, feedstore.Feed)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.ReadRoot(ctx, feedstore.Feed, h.Root)
	if err != nil || r.Operation != op {
		t.Fatalf("operation changed %+v %v", r, err)
	}
}

type failPublicationCAS struct{}

func (failPublicationCAS) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == "POST" && strings.HasSuffix(r.URL.Query().Get("name"), "head/current.json") {
		return nil, fmt.Errorf("interrupted before CAS response")
	}
	return http.DefaultTransport.RoundTrip(r)
}
func feedstoreWithFailedCAS(t *testing.T, endpoint string) *feedstore.Store {
	t.Helper()
	s, err := feedstore.NewTestStore("test", endpoint, func(context.Context) (string, error) { return "test", nil }, &http.Client{Transport: failPublicationCAS{}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func TestDraftExactReceiptCannotOverwriteNewerRow(t *testing.T) {
	p, _, db, _ := storagePublisherFixture(t)
	p.backend = "git"
	old := draftOutboxPayload{BriefYAML: "old", Drafts: []DraftPublication{{DraftID: "draft-old"}}}
	encoded, _ := encodeDraftOutboxPayload(old)
	if err := p.persistOutbox("a", storage.OutboxKindBrief, encoded); err != nil {
		t.Fatal(err)
	}
	p.pending = []BundleBrief{{ID: "a"}}
	p.pendingDrafts = map[string]draftOutboxPayload{"a": old}
	p.draftPublished = func(DraftPublication) error { return nil }
	frozen := p.outboxSnapshot()
	if _, err := db.UpsertPublishOutbox("a", storage.OutboxKindBrief, "newer"); err != nil {
		t.Fatal(err)
	}
	if err := p.finishDraftPublications(frozen); err != nil {
		t.Fatal(err)
	}
	rows, _ := db.ListPublishOutbox()
	if len(rows) != 1 || rows[0].Payload != "newer" {
		t.Fatalf("old completion overwrote newer work: %+v", rows)
	}
}
func TestStorageRemoteCommitLocalReceiptFailureRecoversWithoutRendering(t *testing.T) {
	p, s, _, _ := storagePublisherFixture(t)
	file := filepath.Join(t.TempDir(), "receipt.db")
	db, err := storage.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p.journal = db
	p.outbox = db
	rawdb, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	defer rawdb.Close()
	_, err = rawdb.Exec(`CREATE TRIGGER fail_receipt BEFORE UPDATE ON publication_attempts WHEN NEW.state='committed' BEGIN SELECT RAISE(ABORT,'receipt disk failure'); END`)
	if err != nil {
		t.Fatal(err)
	}
	payload := draftOutboxPayload{BriefYAML: "old", Drafts: []DraftPublication{{DraftID: "draft-old"}}}
	encoded, _ := encodeDraftOutboxPayload(payload)
	if err = p.persistOutbox("a", storage.OutboxKindBrief, encoded); err != nil {
		t.Fatal(err)
	}
	p.pending = []BundleBrief{{ID: "a"}}
	p.pendingDrafts = map[string]draftOutboxPayload{"a": payload}
	p.captureOutbox = true
	rendered := 0
	completed := 0
	p.draftPublished = func(DraftPublication) error { completed++; return nil }
	err = p.withAtomicPublication("commit", func() error {
		rendered++
		return putFixtureSelection(p, map[string]bool{"committed": true})
	})
	if err == nil {
		t.Fatal("receipt failure hidden")
	}
	if completed != 0 {
		t.Fatal("acknowledged before receipt persistence")
	}
	h, _, err := s.ReadHead(context.Background(), feedstore.Feed)
	if err != nil {
		t.Fatal(err)
	}
	rows, _ := db.ListPublishOutbox()
	if len(rows) != 1 {
		t.Fatal("work lost on receipt failure")
	}
	if _, err = rawdb.Exec(`DROP TRIGGER fail_receipt`); err != nil {
		t.Fatal(err)
	}
	if err = p.RecoverPublication(); err != nil {
		t.Fatal(err)
	}
	after, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	if after.Root != h.Root || after.Sequence != 1 || rendered != 1 || completed != 1 {
		t.Fatalf("recovery replayed: %d %d %+v", rendered, completed, after)
	}
	rows, _ = db.ListPublishOutbox()
	if len(rows) != 0 {
		t.Fatalf("work not acknowledged: %+v", rows)
	}
}
func TestStorageCommittedCallbackFailureRetainsExactCompletion(t *testing.T) {
	p, s, db, _ := storagePublisherFixture(t)
	payload := draftOutboxPayload{BriefYAML: "old", Drafts: []DraftPublication{{DraftID: "draft-old"}}}
	encoded, _ := encodeDraftOutboxPayload(payload)
	p.persistOutbox("a", storage.OutboxKindBrief, encoded)
	p.captureOutbox = true
	attempts := 0
	p.draftPublished = func(DraftPublication) error {
		attempts++
		if attempts == 1 {
			return fmt.Errorf("local completion failure")
		}
		return nil
	}
	if err := p.withAtomicPublication("first", func() error { return putFixtureSelection(p, map[string]bool{"committed": true}) }); err == nil {
		t.Fatal("callback failure hidden")
	}
	rows, _ := db.ListPublishOutbox()
	if len(rows) != 1 || !strings.HasPrefix(rows[0].Payload, draftOutboxPrefix) {
		t.Fatalf("missing completion receipt %+v", rows)
	}
	// A newer row is not overwritten or removed by retrying the old callback.
	db.UpsertPublishOutbox("a", storage.OutboxKindBrief, "newer")
	if err := p.RecoverPublication(); err != nil {
		t.Fatal(err)
	}
	rows, _ = db.ListPublishOutbox()
	if len(rows) != 1 || rows[0].Payload != "newer" {
		t.Fatalf("newer completion lost: %+v", rows)
	}
	h, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	if h.Sequence != 1 || attempts != 2 {
		t.Fatal("recommitted on callback retry")
	}
}
func TestStorageSegmentedFlushStagesCompleteCatalogAndAcknowledges(t *testing.T) {
	p, s, db, _ := storagePublisherFixture(t)
	p.UseSegmented = true
	if err := p.Publish(outboxBriefYAML("storage-brief", "Storage brief")); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	h, _, err := s.ReadHead(context.Background(), feedstore.Feed)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := s.Walk(context.Background(), feedstore.Feed, h.Root, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{manifestPath, changelogPath, "site/static/stix/index.json", "site/static/stix.json"} {
		if _, ok := tree[path]; !ok {
			t.Errorf("missing required projection %s: %+v", path, tree)
		}
	}
	rows, _ := db.ListPublishOutbox()
	if len(rows) != 0 {
		t.Fatalf("rows not acknowledged %+v", rows)
	}
}
func TestStorageDigestDefersStandaloneWriteIntoFlush(t *testing.T) {
	p, s, db, _ := storagePublisherFixture(t)
	p.UseSegmented = true
	now := time.Now().UTC()
	draft := storage.Draft{ID: "digest-draft", Status: storage.StatusApproved, Score: 8, Source: "synthetic", BriefYAML: outboxBriefYAML("digest-brief", "Digest brief"), CreatedAt: now}
	if err := db.CreateDraft(&draft); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateDraftStatus(draft.ID, storage.StatusApproved, ""); err != nil {
		t.Fatal(err)
	}
	if err := p.PublishDigest(context.Background(), db, DigestConfig{Now: now}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ReadHead(context.Background(), feedstore.Feed); !errors.Is(err, feedstore.ErrNotFound) {
		t.Fatalf("digest made standalone write: %v", err)
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	h, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	tree, err := s.Walk(context.Background(), feedstore.Feed, h.Root, 100)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for name := range tree {
		if strings.HasPrefix(name, "output/digests/") {
			found = true
		}
	}
	if !found {
		t.Fatal("standalone digest absent from journaled flush")
	}
}
func TestStorageBackfillUsesJournaledMaintenance(t *testing.T) {
	p, s, _, _ := storagePublisherFixture(t)
	brief, err := p.prepareBrief(outboxBriefYAML("maintenance-brief", "Maintenance brief"))
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := EncryptSegment(&SegmentContent{Briefs: []BundleBrief{*brief}}, "2026-03", "2026-03-22T00:00:00Z", p.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.withAtomicPublication("seed", func() error { return putFixtureSegmentSelection(p, "briefs/2026-03.json", envelope) }); err != nil {
		t.Fatal(err)
	}
	if err = p.BackfillMarkdownSlugs([]string{brief.ID}); err != nil {
		t.Fatal(err)
	}
	h, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	if _, err = s.Lookup(context.Background(), feedstore.Feed, h.Root, publicMarkdownPath(*brief)); err != nil {
		t.Fatal(err)
	}
}

func TestStorageEnqueueRequiresDurableJournal(t *testing.T) {
	p := New("", strings.Repeat("a", 64), nil, slog.New(slog.NewTextHandler(io.Discard, nil)), WithBackend("gcs"))
	if err := p.Publish(outboxBriefYAML("unacknowledged", "Unacknowledged")); err == nil {
		t.Fatal("acknowledged GCS work without journal")
	}
	if len(p.pending) != 0 {
		t.Fatal("failed durable enqueue changed buffer")
	}
}
func TestStorageRecoveryBlocksGitRollbackAndChangedConfig(t *testing.T) {
	p, _, db, _ := storagePublisherFixture(t)
	if _, err := db.BeginPublicationAttempt("feed", "unresolved", p.storageFingerprint(), nil); err != nil {
		t.Fatal(err)
	}
	p.backend = "git"
	if _, err := p.RestoreOutbox(); err == nil {
		t.Fatal("legacy restored unresolved GCS inputs")
	}
	if err := p.withAtomicPublication("legacy", func() error { return nil }); err == nil {
		t.Fatal("legacy published across unresolved GCS attempt")
	}
	p.backend = "gcs"
	p.settings.SiteURL = "https://changed.example.org"
	if err := p.RecoverPublication(); err == nil {
		t.Fatal("configuration reinterpreted unresolved attempt")
	}
}

type failMarkdownUpload struct{}

func (failMarkdownUpload) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == "POST" {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(raw))
		if bytes.HasPrefix(raw, []byte("---\n")) {
			return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("projection unavailable")), Header: make(http.Header), Request: r}, nil
		}
	}
	return http.DefaultTransport.RoundTrip(r)
}
func TestStorageRequiredProjectionFailureRetainsWorkAndHead(t *testing.T) {
	p, _, db, endpoint := storagePublisherFixture(t)
	p.UseSegmented = true
	failing, err := feedstore.NewTestStore("test", endpoint, func(context.Context) (string, error) { return "test", nil }, &http.Client{Transport: failMarkdownUpload{}})
	if err != nil {
		t.Fatal(err)
	}
	p.feedStore = failing
	if err = p.Publish(outboxBriefYAML("projection", "Projection")); err != nil {
		t.Fatal(err)
	}
	if err = p.Flush(); err == nil {
		t.Fatal("required projection failure acknowledged a release")
	}
	if _, _, err = failing.ReadHead(context.Background(), feedstore.Feed); !errors.Is(err, feedstore.ErrNotFound) {
		t.Fatalf("projection failure moved head: %v", err)
	}
	rows, _ := db.ListPublishOutbox()
	if len(rows) != 1 || len(p.pending) != 1 {
		t.Fatal("projection failure lost frozen work")
	}
}

type blockPublicationUpload struct {
	entered, release chan struct{}
	once             sync.Once
}

func (b *blockPublicationUpload) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == "POST" && strings.Contains(r.URL.Query().Get("name"), "objects/sha256/") {
		b.once.Do(func() { close(b.entered); <-b.release })
	}
	return http.DefaultTransport.RoundTrip(r)
}
func TestStorageActiveCallerBlocksSecondPublisherBeforeRemoteWork(t *testing.T) {
	p, s, db, endpoint := storagePublisherFixture(t)
	block := &blockPublicationUpload{entered: make(chan struct{}), release: make(chan struct{})}
	slow, err := feedstore.NewTestStore("test", endpoint, func(context.Context) (string, error) { return "test", nil }, &http.Client{Transport: block})
	if err != nil {
		t.Fatal(err)
	}
	p.feedStore = slow
	result := make(chan error, 1)
	go func() {
		result <- p.withAtomicPublication("first", func() error { return putFixtureSelection(p, map[string]bool{"one": true}) })
	}()
	select {
	case <-block.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first publisher did not stage")
	}
	defer func() {
		select {
		case <-block.release:
		default:
			close(block.release)
		}
	}()
	second := New("", p.publicKey, nil, p.logger, WithBackend("gcs"), WithPublicationJournal(db), WithPublicationSettings(p.settings))
	second.feedStore = s
	called := false
	err = second.withAtomicPublication("second", func() error { called = true; return nil })
	if !errors.Is(err, storage.ErrPublicationBusy) || called {
		t.Fatalf("second caller escaped lock: %v callback=%v", err, called)
	}
	// The publication lock holds no SQLite write lock across the blocked upload.
	if _, err = db.UpsertPublishOutbox("new", storage.OutboxKindBrief, "newer"); err != nil {
		t.Fatal(err)
	}
	close(block.release)
	if err = <-result; err != nil {
		t.Fatal(err)
	}
}

func TestStorageSealedCrashBeforeFenceReusesExactPlan(t *testing.T) {
	for _, state := range []string{"sealed", "unknown"} {
		t.Run(state, func(t *testing.T) {
			p, s, db, _ := storagePublisherFixture(t)
			ctx := context.Background()
			a, err := db.BeginPublicationAttempt("feed", "crashed-sealed", p.storageFingerprint(), nil)
			if err != nil {
				t.Fatal(err)
			}
			entry, err := s.Stage(ctx, feedstore.Feed, "feed-metadata", "application/json", strings.NewReader(`{"sealed":true}`))
			if err != nil {
				t.Fatal(err)
			}
			plan := storagePlan{Changes: []feedstore.Change{{Path: manifestPath, Entry: &entry}}}
			raw, _ := json.Marshal(plan)
			digest := ComputeChecksum(raw)
			if err = db.SealPublicationAttempt(a.ID, raw, digest); err != nil {
				t.Fatal(err)
			}
			if state == "unknown" {
				if err = db.MarkPublicationUnknown(a.ID); err != nil {
					t.Fatal(err)
				}
			}
			if err = p.RecoverPublication(); err != nil {
				t.Fatal(err)
			}
			h, _, err := s.ReadHead(ctx, feedstore.Feed)
			if err != nil {
				t.Fatal(err)
			}
			r, err := s.ReadRoot(ctx, feedstore.Feed, h.Root)
			if err != nil || r.Operation.ID != a.ID || r.Operation.PayloadSHA256 != digest {
				t.Fatalf("sealed operation changed: %+v %v", r, err)
			}
			got, err := s.Lookup(ctx, feedstore.Feed, h.Root, manifestPath)
			if err != nil || got != entry {
				t.Fatalf("staged bytes changed: %+v %v", got, err)
			}
		})
	}
}
func TestStorageOperationIdentityMismatchBlocksRecovery(t *testing.T) {
	p, s, db, endpoint := storagePublisherFixture(t)
	ctx := context.Background()
	a, err := db.BeginPublicationAttempt("feed", "collision", p.storageFingerprint(), nil)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := s.Stage(ctx, feedstore.Feed, "feed-metadata", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	plan := storagePlan{Changes: []feedstore.Change{{Path: manifestPath, Entry: &entry}}}
	raw, _ := json.Marshal(plan)
	db.SealPublicationAttempt(a.ID, raw, strings.Repeat("a", 64))
	db.MarkPublicationUnknown(a.ID)
	failed := feedstoreWithFailedCAS(t, endpoint)
	_, err = failed.Commit(ctx, feedstore.Feed, nil, 0, feedstore.Operation{ID: a.ID, PayloadSHA256: strings.Repeat("b", 64)}, nil, plan.Changes)
	if !errors.Is(err, feedstore.ErrUnknown) {
		t.Fatal(err)
	}
	if err = p.RecoverPublication(); !errors.Is(err, feedstore.ErrOperation) {
		t.Fatalf("identity collision reinterpreted: %v", err)
	}
	unresolved, err := db.UnresolvedPublicationAttempt("feed")
	if err != nil || unresolved == nil || unresolved.ID != a.ID || unresolved.State != "unknown" {
		t.Fatalf("collision lost durable attempt: %+v %v", unresolved, err)
	}
	if _, _, err = s.ReadHead(ctx, feedstore.Feed); !errors.Is(err, feedstore.ErrNotFound) {
		t.Fatalf("collision moved head: %v", err)
	}
}
func TestStorageRejectedDraftIsNotCompleted(t *testing.T) {
	p, _, db, _ := storagePublisherFixture(t)
	p.UseSegmented = true
	if err := p.Publish(outboxBriefYAML("old", "Original")); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	// A changed first-publication time is an invalid revision discovered inside
	// the transaction after the frozen work was captured.
	revision := strings.Replace(outboxBriefYAML("old", "Original"), "2026-02-20T10:00:00Z", "2026-03-20T10:00:00Z", 1)
	done := 0
	p.draftPublished = func(DraftPublication) error { done++; return nil }
	if err := p.PublishDraft(revision, "rejected", ""); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	if done != 0 {
		t.Fatal("rejected draft was acknowledged")
	}
	rows, _ := db.ListPublishOutbox()
	if len(rows) != 0 {
		t.Fatalf("rejected row retained: %+v", rows)
	}
	if len(p.RejectedBriefIDs()) != 1 {
		t.Fatal("revision did not exercise rejection")
	}
}

func TestStorageRepairManifestUsesPinnedJournaledTransaction(t *testing.T) {
	p, s, _, _ := storagePublisherFixture(t)
	envelope, err := EncryptSegment(&SegmentContent{}, "1", "2026-03-22T00:00:00Z", p.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.withAtomicPublication("seed", func() error { return putFixtureSegmentSelection(p, "briefs/2026-03.json", envelope) }); err != nil {
		t.Fatal(err)
	}
	if err = p.RepairManifest(); err != nil {
		t.Fatal(err)
	}
	h, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	raw, _, err := p.fetchJSONFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest SegmentManifest
	if err = json.Unmarshal(raw, &manifest); err != nil || len(manifest.Segments) != 1 || h.Sequence != 2 {
		t.Fatalf("repair %+v %v", manifest, err)
	}
}

// A real minimal selection keeps transaction/recovery fixtures consumer-valid.
func putFixtureSelection(p *Publisher, extra map[string]bool) error {
	checksum, err := p.getFileSHA("output/briefs/2025.json")
	if err != nil {
		return err
	}
	if checksum == "" {
		envelope, e := EncryptSegment(&SegmentContent{}, "1", "2026-03-22T00:00:00Z", p.publicKey)
		if e != nil {
			return e
		}
		checksum, err = p.putFile("output/briefs/2025.json", envelope, "", "")
		if err != nil {
			return err
		}
	}
	manifest := map[string]any{"version": "1", "segments": []SegmentEntry{{Path: "briefs/2025.json", Checksum: checksum}}}
	for key, value := range extra {
		manifest[key] = value
	}
	return p.putJSONFile(manifestPath, manifest, "", "")
}
func putFixtureSegmentSelection(p *Publisher, name string, envelope *BundleManifest) error {
	checksum, err := p.putFile("output/"+name, envelope, "", "")
	if err != nil {
		return err
	}
	content, err := DecryptSegment(envelope, p.publicKey)
	if err != nil {
		return err
	}
	return p.putJSONFile(manifestPath, &SegmentManifest{Version: "1", Segments: []SegmentEntry{{Path: name, Checksum: checksum, BriefCount: len(content.Briefs)}}}, "", "")
}
