package publisher

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

const (
	pruneBucket    = "test-feed-bundles"
	prunePrefix    = "objects/sha256"
	pruneRetention = 7 * 24 * time.Hour
)

type fakeGCSObject struct {
	data       []byte
	generation string
	created    time.Time
}

// fakeGCS implements the few GCS JSON API calls the pruner and storeObject use.
type fakeGCS struct {
	mu           sync.Mutex
	objects      map[string]*fakeGCSObject
	generation   int
	pageSize     int
	ignorePrefix bool // list everything, as a misbehaving server might
	listStatus   int
	listBody     string
	deleteStatus map[string]int
	onList       func()
	block        chan struct{}
	requests     []string
	deletes      []string // object names, in request order
	deleteQuery  []url.Values
	lists        int
}

func (g *fakeGCS) put(name string, data []byte, created time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.generation++
	g.objects[name] = &fakeGCSObject{data: data, generation: strconv.Itoa(1700000000000000 + g.generation), created: created}
}

func (g *fakeGCS) roundTrip(req *http.Request) (*http.Response, error) {
	if g.block != nil {
		select {
		case <-g.block:
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.requests = append(g.requests, req.Method+" "+req.URL.RequestURI())
	base := "/storage/v1/b/" + pruneBucket + "/o"
	switch {
	case req.Method == http.MethodGet && req.URL.Path == base:
		g.lists++
		if g.onList != nil {
			g.mu.Unlock()
			g.onList()
			g.mu.Lock()
		}
		if g.listStatus != 0 {
			return objectResponse(g.listStatus, []byte(`{}`)), nil
		}
		if g.listBody != "" {
			return objectResponse(http.StatusOK, []byte(g.listBody)), nil
		}
		prefix := req.URL.Query().Get("prefix")
		names := []string{}
		for name := range g.objects {
			if g.ignorePrefix || strings.HasPrefix(name, prefix) {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		start := 0
		if token := req.URL.Query().Get("pageToken"); token != "" {
			start, _ = strconv.Atoi(token)
		}
		size := g.pageSize
		if size == 0 {
			size = 1000
		}
		end := min(start+size, len(names))
		type item struct {
			Name        string `json:"name"`
			Generation  string `json:"generation"`
			TimeCreated string `json:"timeCreated"`
			Size        string `json:"size"`
		}
		page := struct {
			Items         []item `json:"items,omitempty"`
			NextPageToken string `json:"nextPageToken,omitempty"`
		}{}
		for _, name := range names[start:end] {
			o := g.objects[name]
			page.Items = append(page.Items, item{name, o.generation, o.created.UTC().Format(time.RFC3339Nano), strconv.Itoa(len(o.data))})
		}
		if end < len(names) {
			page.NextPageToken = strconv.Itoa(end)
		}
		raw, _ := json.Marshal(page)
		return objectResponse(http.StatusOK, raw), nil
	case req.Method == http.MethodDelete && strings.HasPrefix(req.URL.EscapedPath(), base+"/"):
		name, err := url.PathUnescape(strings.TrimPrefix(req.URL.EscapedPath(), base+"/"))
		if err != nil {
			return objectResponse(http.StatusBadRequest, nil), nil
		}
		g.deletes = append(g.deletes, name)
		g.deleteQuery = append(g.deleteQuery, req.URL.Query())
		if status, ok := g.deleteStatus[name]; ok {
			return objectResponse(status, nil), nil
		}
		o, ok := g.objects[name]
		if !ok {
			return objectResponse(http.StatusNotFound, nil), nil
		}
		q := req.URL.Query()
		if q.Get("generation") != o.generation || q.Get("ifGenerationMatch") != o.generation {
			return objectResponse(http.StatusPreconditionFailed, nil), nil
		}
		delete(g.objects, name)
		return objectResponse(http.StatusNoContent, nil), nil
	case req.Method == http.MethodPost:
		name := req.URL.Query().Get("name")
		data, _ := io.ReadAll(req.Body)
		if _, ok := g.objects[name]; ok {
			return objectResponse(http.StatusPreconditionFailed, nil), nil
		}
		g.generation++
		g.objects[name] = &fakeGCSObject{data: data, generation: strconv.Itoa(1700000000000000 + g.generation), created: time.Now()}
		return objectResponse(http.StatusOK, []byte(`{}`)), nil
	case (req.Method == http.MethodGet || req.Method == http.MethodHead) && strings.HasPrefix(req.URL.Path, "/"+pruneBucket+"/"):
		o, ok := g.objects[strings.TrimPrefix(req.URL.Path, "/"+pruneBucket+"/")]
		if !ok {
			return objectResponse(http.StatusNotFound, nil), nil
		}
		if req.Method == http.MethodHead {
			response := objectResponse(http.StatusOK, nil)
			response.ContentLength = int64(len(o.data))
			return response, nil
		}
		return objectResponse(http.StatusOK, o.data), nil
	}
	return nil, fmt.Errorf("unexpected object request %s %s", req.Method, req.URL)
}

func (g *fakeGCS) exists(name string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.objects[name]
	return ok
}

func (g *fakeGCS) requestCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.requests)
}

type memPruneStore struct {
	data     []byte
	failSave bool
	failLoad bool
	saves    int
}

func (s *memPruneStore) load() ([]byte, error) {
	if s.failLoad {
		return nil, errors.New("disk unreadable")
	}
	return s.data, nil
}

func (s *memPruneStore) save(raw []byte) error {
	if s.failSave {
		return errors.New("disk full")
	}
	s.saves++
	s.data = append([]byte(nil), raw...)
	return nil
}

type pruneFixture struct {
	t     *testing.T
	repo  *fakeFeedRepo
	p     *Publisher
	gcs   *fakeGCS
	store *memPruneStore
	now   time.Time
	logs  *bytes.Buffer
	seq   int
}

func newPruneFixture(t *testing.T) *pruneFixture {
	t.Helper()
	repo, p := newFakeFeedRepo(t)
	f := &pruneFixture{t: t, repo: repo, p: p, gcs: &fakeGCS{objects: map[string]*fakeGCSObject{}}, store: &memPruneStore{}, now: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC), logs: &bytes.Buffer{}}
	p.settings.ObjectBucket = pruneBucket
	p.settings.ObjectRetention = pruneRetention
	p.logger = slog.New(slog.NewJSONHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	p.pruneClock = func() time.Time { return f.now }
	p.pruneStore = f.store
	WithObjectPruning()(p)
	p.objectClient = &http.Client{Transport: objectTransport(f.gcs.roundTrip)}
	return f
}

// object stores a unique payload in the bucket, created age ago, and returns its hash.
func (f *pruneFixture) object(age time.Duration) string {
	f.t.Helper()
	f.seq++
	data := []byte(fmt.Sprintf(`{"payload":%d,"pad":"%s"}`, f.seq, strings.Repeat("x", 40)))
	hash := ComputeChecksum(data)
	f.gcs.put(prunePrefix+"/"+hash+".json", data, f.now.Add(-age))
	return hash
}

func (f *pruneFixture) pointerBytes(hash string) []byte {
	f.t.Helper()
	f.gcs.mu.Lock()
	o := f.gcs.objects[prunePrefix+"/"+hash+".json"]
	f.gcs.mu.Unlock()
	size := 40
	if o != nil {
		size = len(o.data)
	}
	raw, err := json.Marshal(ObjectReference{Type: "craftedsignal.feed-object", Version: 1, URL: "https://storage.googleapis.com/" + pruneBucket + "/" + prunePrefix + "/" + hash + ".json", SHA256: hash, Size: int64(size)})
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

func (f *pruneFixture) reference(path, hash string) {
	f.repo.mu.Lock()
	f.repo.files[path] = f.pointerBytes(hash)
	f.repo.mu.Unlock()
}

func (f *pruneFixture) setFile(path string, raw []byte) {
	f.repo.mu.Lock()
	f.repo.files[path] = raw
	f.repo.mu.Unlock()
}

func (f *pruneFixture) unreference(path string) {
	f.repo.mu.Lock()
	delete(f.repo.files, path)
	f.repo.mu.Unlock()
}

// run performs one pass as if a publication had just succeeded.
func (f *pruneFixture) run() {
	f.p.pruneLast = time.Time{}
	f.logs.Reset()
	f.p.pruneFeedObjectsAfterPublication()
}

// observeUntil runs unasserted passes every 23 hours so the observation gap
// never exceeds pruneObservationGap, then moves the clock to until.
func (f *pruneFixture) observeUntil(until time.Time) {
	f.t.Helper()
	for until.Sub(f.now) > 23*time.Hour {
		f.now = f.now.Add(23 * time.Hour)
		f.run()
	}
	f.now = until
}

func (f *pruneFixture) marks() map[string]time.Time {
	f.t.Helper()
	if f.store.data == nil {
		return map[string]time.Time{}
	}
	var state objectPruneState
	if err := json.Unmarshal(f.store.data, &state); err != nil {
		f.t.Fatalf("state: %v", err)
	}
	return state.Unreferenced
}

func (f *pruneFixture) seedMarks(marks map[string]time.Time) {
	f.t.Helper()
	if err := saveObjectPruneState(f.store, pruneBucket, prunePrefix, marks, f.now); err != nil {
		f.t.Fatal(err)
	}
	f.store.saves = 0
}

func (f *pruneFixture) records() []map[string]any {
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(f.logs.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			f.t.Fatalf("log line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func (f *pruneFixture) record(msg string) map[string]any {
	for _, rec := range f.records() {
		if rec["msg"] == msg {
			return rec
		}
	}
	return nil
}

// expectSkipped requires exactly one skip warning with the reason, no INFO pass
// line, no ERROR, and no deletion.
func (f *pruneFixture) expectSkipped(reason string) map[string]any {
	f.t.Helper()
	var skipped []map[string]any
	for _, rec := range f.records() {
		if rec["level"] == "ERROR" {
			f.t.Fatalf("prune logged ERROR: %v", rec)
		}
		if rec["msg"] == "feed object pruning skipped" {
			skipped = append(skipped, rec)
		}
		if rec["msg"] == "feed object pruning pass" {
			f.t.Fatalf("completed pass reported alongside expected skip %q: %s", reason, f.logs.String())
		}
	}
	if len(skipped) != 1 || skipped[0]["reason"] != reason || skipped[0]["level"] != "WARN" {
		f.t.Fatalf("want one WARN skip %q, got %v\n%s", reason, skipped, f.logs.String())
	}
	if len(f.gcs.deletes) != 0 {
		f.t.Fatalf("deleted %v despite abort %q", f.gcs.deletes, reason)
	}
	return skipped[0]
}

func (f *pruneFixture) expectPass(referenced, stored, unreferenced, eligible, deleted int) map[string]any {
	f.t.Helper()
	rec := f.record("feed object pruning pass")
	if rec == nil {
		f.t.Fatalf("no pass line:\n%s", f.logs.String())
	}
	for k, want := range map[string]int{"referenced": referenced, "stored": stored, "unreferenced": unreferenced, "eligible": eligible, "deleted": deleted} {
		if int(rec[k].(float64)) != want {
			f.t.Fatalf("%s=%v want %d: %s", k, rec[k], want, f.logs.String())
		}
	}
	for _, k := range []string{"deleted_bytes", "unreferenced_bytes"} {
		if _, ok := rec[k]; !ok {
			f.t.Fatalf("missing %s", k)
		}
	}
	return rec
}

func TestObjectPruneDisabledNeverTouchesGCS(t *testing.T) {
	for name, mutate := range map[string]func(*pruneFixture){
		"zero retention":  func(f *pruneFixture) { f.p.settings.ObjectRetention = 0 },
		"below minimum":   func(f *pruneFixture) { f.p.settings.ObjectRetention = 23 * time.Hour },
		"negative":        func(f *pruneFixture) { f.p.settings.ObjectRetention = -time.Hour },
		"no bucket":       func(f *pruneFixture) { f.p.settings.ObjectBucket = "" },
		"gcs backend":     func(f *pruneFixture) { f.p.backend = "gcs" },
		"explicit gitish": func(f *pruneFixture) { f.p.backend = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newPruneFixture(t)
			old := f.object(60 * 24 * time.Hour)
			f.seedMarks(map[string]time.Time{old: f.now.Add(-30 * 24 * time.Hour)})
			mutate(f)
			f.run()
			if f.gcs.requestCount() != 0 || f.logs.Len() != 0 || len(f.repo.requests) != 0 {
				t.Fatalf("disabled pruning made requests: gcs=%v repo=%v logs=%s", f.gcs.requests, f.repo.requests, f.logs.String())
			}
		})
	}
}

func TestObjectPruneLifecycleDeletesOnlyAfterMarkAndAgeExceedRetention(t *testing.T) {
	f := newPruneFixture(t)
	keep := f.object(40 * 24 * time.Hour)
	stale := f.object(40 * 24 * time.Hour)
	f.reference("output/briefs/2026-12.json", keep)
	staleName := prunePrefix + "/" + stale + ".json"
	staleGeneration := f.gcs.objects[staleName].generation

	f.run() // first sight: mark only
	f.expectPass(1, 2, 1, 0, 0)
	if !f.gcs.exists(staleName) || len(f.gcs.deletes) != 0 {
		t.Fatal("first pass deleted")
	}
	if got := f.marks(); len(got) != 1 || !got[stale].Equal(f.now) {
		t.Fatalf("marks %v", got)
	}
	first := f.now

	f.now = f.now.Add(time.Hour)
	f.run()
	f.expectPass(1, 2, 1, 0, 0)
	if !f.marks()[stale].Equal(first) {
		t.Fatal("existing mark was refreshed")
	}

	f.observeUntil(first.Add(pruneRetention - time.Minute))
	f.run()
	f.expectPass(1, 2, 1, 0, 0)

	f.observeUntil(first.Add(pruneRetention))
	f.run()
	rec := f.expectPass(1, 2, 1, 1, 1)
	if rec["deleted_bytes"].(float64) <= 0 || rec["unreferenced_bytes"].(float64) <= 0 {
		t.Fatalf("byte counts %v", rec)
	}
	if f.gcs.exists(staleName) || !f.gcs.exists(prunePrefix+"/"+keep+".json") {
		t.Fatal("wrong object deleted")
	}
	if len(f.gcs.deletes) != 1 || f.gcs.deletes[0] != staleName {
		t.Fatalf("deletes %v", f.gcs.deletes)
	}
	q := f.gcs.deleteQuery[0]
	if q.Get("generation") == "" || q.Get("generation") != q.Get("ifGenerationMatch") || q.Get("generation") != staleGeneration {
		t.Fatalf("delete preconditions %v (generation %s)", q, staleGeneration)
	}
	if !strings.Contains(f.gcs.requests[len(f.gcs.requests)-1], "%2F") {
		t.Fatalf("object name was not path-escaped: %v", f.gcs.requests)
	}
	if _, ok := f.marks()[stale]; ok {
		t.Fatal("deleted object kept its mark")
	}
}

func TestObjectPruneNeedsBothOldMarkAndOldObject(t *testing.T) {
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	young := f.object(24 * time.Hour)          // created recently, mark ancient
	freshMark := f.object(60 * 24 * time.Hour) // created long ago, mark recent
	f.seedMarks(map[string]time.Time{young: f.now.Add(-30 * 24 * time.Hour), freshMark: f.now.Add(-time.Hour)})
	f.run()
	f.expectPass(1, 3, 2, 0, 0)
	if len(f.gcs.deletes) != 0 {
		t.Fatalf("deleted %v", f.gcs.deletes)
	}
}

func TestObjectPruneReferencedAgainLosesMark(t *testing.T) {
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	back := f.object(60 * 24 * time.Hour)
	f.seedMarks(map[string]time.Time{back: f.now.Add(-30 * 24 * time.Hour)})
	f.reference("output/briefs/2026-11.json", back)
	f.run()
	f.expectPass(2, 2, 0, 0, 0)
	if len(f.marks()) != 0 || len(f.gcs.deletes) != 0 {
		t.Fatalf("marks=%v deletes=%v", f.marks(), f.gcs.deletes)
	}
	// Unreferenced again later: the timer restarts, so it is not deletable yet.
	f.unreference("output/briefs/2026-11.json")
	f.now = f.now.Add(time.Hour)
	f.run()
	f.expectPass(1, 2, 1, 0, 0)
	if !f.marks()[back].Equal(f.now) || len(f.gcs.deletes) != 0 {
		t.Fatalf("marks=%v deletes=%v", f.marks(), f.gcs.deletes)
	}
}

func TestObjectPruneStateForVanishedObjectsIsDropped(t *testing.T) {
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	ghost := ComputeChecksum([]byte("ghost"))
	f.seedMarks(map[string]time.Time{ghost: f.now.Add(-time.Hour)})
	f.run()
	f.expectPass(1, 1, 0, 0, 0)
	if len(f.marks()) != 0 {
		t.Fatalf("marks %v", f.marks())
	}
}

func TestObjectPruneFutureMarkIsRestarted(t *testing.T) {
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	skewed := f.object(60 * 24 * time.Hour)
	f.seedMarks(map[string]time.Time{skewed: f.now.Add(48 * time.Hour)})
	f.now = f.now.Add(30 * 24 * time.Hour)
	f.seedMarks(map[string]time.Time{skewed: f.now.Add(48 * time.Hour)})
	f.run()
	if !f.marks()[skewed].Equal(f.now) || len(f.gcs.deletes) != 0 {
		t.Fatalf("marks=%v deletes=%v", f.marks(), f.gcs.deletes)
	}
}

func TestObjectPruneRateLimitAndRecentStoreProtection(t *testing.T) {
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	f.p.pruneFeedObjectsAfterPublication()
	lists := f.gcs.lists
	f.now = f.now.Add(9 * time.Minute)
	f.p.pruneFeedObjectsAfterPublication()
	if f.gcs.lists != lists {
		t.Fatal("pass ran again inside the 10 minute window")
	}
	f.now = f.now.Add(2 * time.Minute)
	f.p.pruneFeedObjectsAfterPublication()
	if f.gcs.lists != lists+1 {
		t.Fatal("pass did not run after the window")
	}

	// An object this process just stored is protected even though it is old,
	// unreferenced and carries an ancient mark.
	f2 := newPruneFixture(t)
	f2.reference("output/briefs/2026-12.json", f2.object(60*24*time.Hour))
	restored := f2.object(60 * 24 * time.Hour)
	f2.seedMarks(map[string]time.Time{restored: f2.now.Add(-30 * 24 * time.Hour)})
	f2.p.noteObjectStored(restored)
	f2.now = f2.now.Add(time.Hour)
	f2.run()
	f2.expectPass(1, 2, 0, 0, 0)
	if len(f2.gcs.deletes) != 0 || len(f2.marks()) != 0 {
		t.Fatalf("recently stored object not protected: %v %v", f2.gcs.deletes, f2.marks())
	}
}

func TestObjectPruneBlobClassificationIsCachedPerBlobSHA(t *testing.T) {
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	f.run()
	first := countRequests(f.repo, "GET git/blobs/")
	f.run()
	if again := countRequests(f.repo, "GET git/blobs/"); again != first || first != 1 {
		t.Fatalf("blob fetches first=%d total=%d", first, again)
	}
}

func countRequests(r *fakeFeedRepo, prefix string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, req := range r.requests {
		if strings.HasPrefix(req, prefix) {
			n++
		}
	}
	return n
}

func TestObjectPruneStateSurvivesRestartAndCorruptStateRestartsTimers(t *testing.T) {
	dir := t.TempDir()
	db, err := storage.Open(dir + "/journal.db")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	f := newPruneFixture(t)
	f.p.pruneStore, f.p.journal = nil, db
	keep := f.object(60 * 24 * time.Hour)
	stale := f.object(60 * 24 * time.Hour)
	f.reference("output/briefs/2026-12.json", keep)
	f.run()
	f.expectPass(1, 2, 1, 0, 0)
	first := f.now
	path, err := db.SidecarPath(objectPruneStateSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("state file missing: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) > 0 {
		for _, e := range entries {
			if strings.Contains(e.Name(), ".tmp-") {
				t.Fatalf("temporary state file left behind: %s", e.Name())
			}
		}
	}

	// A new Publisher on the same journal keeps the original mark and deletes
	// once retention has elapsed since the first sighting.
	restart := func() *Publisher {
		np := &Publisher{repoSlug: f.p.repoSlug, apiURL: f.p.apiURL, client: f.p.client, tokenFn: f.p.tokenFn, logger: f.p.logger,
			settings: f.p.settings, objectClient: f.p.objectClient, journal: db, pruneClock: f.p.pruneClock, objectPruning: true}
		return np
	}
	f.observeUntil(first.Add(pruneRetention - time.Hour))
	f.p = restart()
	f.now = first.Add(pruneRetention)
	f.run()
	f.expectPass(1, 2, 1, 1, 1)
	if f.gcs.exists(prunePrefix + "/" + stale + ".json") {
		t.Fatal("restart reset the timer")
	}

	// Corrupt state: timers restart, nothing is deleted, one warning explains it.
	stale2 := f.object(60 * 24 * time.Hour)
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.p = restart()
	f.now = f.now.Add(30 * 24 * time.Hour)
	f.run()
	f.expectPass(1, 2, 1, 0, 0)
	if f.record("feed object pruning state corrupt; restarting retention timers") == nil {
		t.Fatalf("no corruption warning:\n%s", f.logs.String())
	}
	if len(f.gcs.deletes) != 1 || !f.gcs.exists(prunePrefix+"/"+stale2+".json") {
		t.Fatalf("corrupt state allowed deletion: %v", f.gcs.deletes)
	}
	var state objectPruneState
	raw, _ := os.ReadFile(path)
	if err := json.Unmarshal(raw, &state); err != nil || !state.Unreferenced[stale2].Equal(f.now) {
		t.Fatalf("state not rewritten fresh: %v %s", err, raw)
	}
}

func TestObjectPruneStateFromOtherLocationOrWithBadHashRestartsTimers(t *testing.T) {
	for name, raw := range map[string]string{
		"other bucket": `{"version":1,"bucket":"other","prefix":"objects/sha256","unreferenced_since":{}}`,
		"other prefix": `{"version":1,"bucket":"test-feed-bundles","prefix":"x","unreferenced_since":{}}`,
		"bad version":  `{"version":2,"bucket":"test-feed-bundles","prefix":"objects/sha256","unreferenced_since":{}}`,
		"bad hash":     `{"version":1,"bucket":"test-feed-bundles","prefix":"objects/sha256","unreferenced_since":{"../x":"2020-01-01T00:00:00Z"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newPruneFixture(t)
			f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
			stale := f.object(60 * 24 * time.Hour)
			if name != "bad hash" {
				raw = strings.Replace(raw, `"unreferenced_since":{}`, `"unreferenced_since":{"`+stale+`":"2020-01-01T00:00:00Z"}`, 1)
			}
			f.store.data = []byte(raw)
			f.run()
			f.expectPass(1, 2, 1, 0, 0)
			if len(f.gcs.deletes) != 0 {
				t.Fatalf("deleted %v", f.gcs.deletes)
			}
		})
	}
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	f.store.failLoad = true
	f.run()
	f.expectPass(1, 1, 0, 0, 0)
	if f.record("feed object pruning state unreadable; restarting retention timers") == nil {
		t.Fatal("unreadable state not reported")
	}
}

func TestObjectPruneAbortsWithoutDeletingAnything(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		arrange      func(*pruneFixture)
	}{
		{"truncated tree", "tree_unavailable", func(f *pruneFixture) { f.repo.truncateTrees = true }},
		{"tree entry without size", "tree_unavailable", func(f *pruneFixture) { f.repo.omitTreeSizes = true }},
		{"blob fetch error", "blob_unavailable", func(f *pruneFixture) { f.repo.blobStatus = http.StatusInternalServerError }},
		{"pointer fails validation", "pointer_invalid", func(f *pruneFixture) {
			f.setFile("output/briefs/2026-11.json", []byte(`{"type":"craftedsignal.feed-object","version":2,"url":"https://storage.googleapis.com/test-feed-bundles/objects/sha256/x.json","sha256":"zz","size":4}`))
		}},
		{"pointer with foreign host", "pointer_invalid", func(f *pruneFixture) {
			h := strings.Repeat("a", 64)
			f.setFile("output/briefs/2026-11.json", []byte(`{"type":"craftedsignal.feed-object","version":1,"url":"https://evil.example/test-feed-bundles/objects/sha256/`+h+`.json","sha256":"`+h+`","size":4}`))
		}},
		{"undecodable pointer-looking document", "pointer_invalid", func(f *pruneFixture) {
			f.setFile("output/briefs/2026-11.json", []byte(`{"type":"craftedsignal.feed-object",`))
		}},
		{"no references", "no_references", func(f *pruneFixture) { f.unreference("output/briefs/2026-12.json") }},
		{"list error", "list_failed", func(f *pruneFixture) { f.gcs.listStatus = http.StatusInternalServerError }},
		{"list forbidden", "list_failed", func(f *pruneFixture) { f.gcs.listStatus = http.StatusForbidden }},
		{"malformed list page", "list_failed", func(f *pruneFixture) { f.gcs.listBody = `{"items":[` }},
		{"malformed list entry", "list_failed", func(f *pruneFixture) {
			f.gcs.listBody = `{"items":[{"name":"objects/sha256/` + strings.Repeat("a", 64) + `.json","generation":"x","timeCreated":"nope","size":"1"}]}`
		}},
		{"referenced object missing", "referenced_object_missing", func(f *pruneFixture) {
			h := ComputeChecksum([]byte("never uploaded"))
			f.setFile("output/briefs/2026-11.json", []byte(`{"type":"craftedsignal.feed-object","version":1,"url":"https://storage.googleapis.com/test-feed-bundles/objects/sha256/`+h+`.json","sha256":"`+h+`","size":14}`))
		}},
		{"referenced object size mismatch", "referenced_object_mismatch", func(f *pruneFixture) {
			h := f.object(60 * 24 * time.Hour)
			f.setFile("output/briefs/2026-11.json", []byte(`{"type":"craftedsignal.feed-object","version":1,"url":"https://storage.googleapis.com/test-feed-bundles/objects/sha256/`+h+`.json","sha256":"`+h+`","size":7}`))
		}},
		{"state save failure", "state_unwritable", func(f *pruneFixture) { f.store.failSave = true }},
		{"no durable journal", "state_unwritable", func(f *pruneFixture) { f.p.pruneStore = nil }},
		{"branch moved before deletion", "branch_moved", func(f *pruneFixture) {
			f.gcs.onList = func() { f.repo.mu.Lock(); f.repo.head = "someone-else"; f.repo.mu.Unlock() }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPruneFixture(t)
			f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
			stale := f.object(60 * 24 * time.Hour)
			f.seedMarks(map[string]time.Time{stale: f.now.Add(-30 * 24 * time.Hour)})
			tc.arrange(f)
			f.run()
			var rec map[string]any
			if tc.reason == "referenced_object_missing" || tc.reason == "referenced_object_mismatch" {
				rec = f.expectDamagedTreeError(tc.reason)
			} else {
				rec = f.expectSkipped(tc.reason)
			}
			if rec["error"] == nil && tc.reason != "no_references" {
				t.Fatalf("no error field: %v", rec)
			}
			if !f.gcs.exists(prunePrefix + "/" + stale + ".json") {
				t.Fatal("eligible object removed")
			}
		})
	}
}

func TestObjectPruneMissingReferenceErrorsWithCountAndAtMostFiveHashes(t *testing.T) {
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	for i := 0; i < 8; i++ {
		h := ComputeChecksum([]byte(fmt.Sprint("missing", i)))
		f.setFile(fmt.Sprintf("output/briefs/m%d.json", i), []byte(`{"type":"craftedsignal.feed-object","version":1,"url":"https://storage.googleapis.com/test-feed-bundles/objects/sha256/`+h+`.json","sha256":"`+h+`","size":9}`))
	}
	f.run()
	rec := f.expectDamagedTreeError("referenced_object_missing")
	hashes, _ := rec["hashes"].([]any)
	if rec["missing"].(float64) != 8 || len(hashes) != 5 {
		t.Fatalf("missing=%v hashes=%v", rec["missing"], hashes)
	}
}

func TestObjectPruneIgnoresNamesOutsideTheContentAddressedPattern(t *testing.T) {
	f := newPruneFixture(t)
	f.gcs.ignorePrefix = true
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	h := ComputeChecksum([]byte("x"))
	odd := []string{
		prunePrefix + "/readme.json",
		prunePrefix + "/" + strings.ToUpper(h) + ".json",
		prunePrefix + "/" + h + ".json.bak",
		prunePrefix + "/" + h[:63] + ".json",
		prunePrefix + "/sub/" + h + ".json",
		prunePrefix + "/" + h + ".JSON",
		prunePrefix + h + ".json",
		"other/prefix/" + h + ".json",
		"objects/sha2567/" + h + ".json",
		"x" + prunePrefix + "/" + h + ".json",
	}
	for _, name := range odd {
		f.gcs.put(name, []byte("keep me"), f.now.Add(-90*24*time.Hour))
	}
	f.seedMarks(map[string]time.Time{h: f.now.Add(-60 * 24 * time.Hour)})
	f.run()
	f.expectPass(1, 1, 0, 0, 0)
	for _, name := range odd {
		if !f.gcs.exists(name) {
			t.Fatalf("%s was deleted", name)
		}
	}
	if len(f.gcs.deletes) != 0 {
		t.Fatalf("deletes %v", f.gcs.deletes)
	}
}

func TestObjectPruneManagesOnlyTheConfiguredLocation(t *testing.T) {
	f := newPruneFixture(t)
	ours := f.object(60 * 24 * time.Hour)
	f.reference("output/briefs/2026-12.json", ours)
	stale := f.object(60 * 24 * time.Hour)
	// Pointers to another bucket and another prefix name the stale hash but do
	// not reference the object managed here.
	f.setFile("output/briefs/other-bucket.json", []byte(`{"type":"craftedsignal.feed-object","version":1,"url":"https://storage.googleapis.com/another-bucket/objects/sha256/`+stale+`.json","sha256":"`+stale+`","size":10}`))
	f.setFile("output/briefs/other-prefix.json", []byte(`{"type":"craftedsignal.feed-object","version":1,"url":"https://storage.googleapis.com/test-feed-bundles/objects/other/`+stale+`.json","sha256":"`+stale+`","size":10}`))
	f.seedMarks(map[string]time.Time{stale: f.now.Add(-30 * 24 * time.Hour)})
	f.run()
	// The foreign pointers neither protect nor widen the managed set: only the
	// configured location is read, listed or deleted from.
	f.expectPass(1, 2, 1, 1, 1)
	if f.gcs.exists(prunePrefix+"/"+stale+".json") || !f.gcs.exists(prunePrefix+"/"+ours+".json") {
		t.Fatal("wrong objects removed")
	}
	for _, req := range f.gcs.requests {
		if strings.Contains(req, "another-bucket") || strings.Contains(req, "objects/other") {
			t.Fatalf("touched a foreign location: %s", req)
		}
	}
}

func TestObjectPrunePointerOnlyForeignMeansNoReferences(t *testing.T) {
	f := newPruneFixture(t)
	stale := f.object(60 * 24 * time.Hour)
	f.setFile("output/briefs/other.json", []byte(`{"type":"craftedsignal.feed-object","version":1,"url":"https://storage.googleapis.com/another-bucket/objects/sha256/`+stale+`.json","sha256":"`+stale+`","size":10}`))
	f.seedMarks(map[string]time.Time{stale: f.now.Add(-30 * 24 * time.Hour)})
	f.run()
	f.expectSkipped("no_references")
}

func TestObjectPruneDeleteResponses(t *testing.T) {
	setup := func() (*pruneFixture, []string) {
		f := newPruneFixture(t)
		f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
		var hashes []string
		marks := map[string]time.Time{}
		for i := 0; i < 4; i++ {
			h := f.object(60 * 24 * time.Hour)
			hashes = append(hashes, h)
			marks[h] = f.now.Add(-time.Duration(30+i) * 24 * time.Hour) // later index = older mark
		}
		f.seedMarks(marks)
		return f, hashes
	}
	name := func(h string) string { return prunePrefix + "/" + h + ".json" }

	t.Run("oldest mark first and 404 or 412 continue", func(t *testing.T) {
		f, h := setup()
		f.gcs.deleteStatus = map[string]int{name(h[3]): http.StatusNotFound, name(h[2]): http.StatusPreconditionFailed}
		f.run()
		want := []string{name(h[3]), name(h[2]), name(h[1]), name(h[0])}
		if strings.Join(f.gcs.deletes, ",") != strings.Join(want, ",") {
			t.Fatalf("order %v", f.gcs.deletes)
		}
		f.expectPass(1, 5, 4, 4, 2)
		marks := f.marks()
		if _, ok := marks[h[3]]; ok {
			t.Fatal("already-gone object kept its mark")
		}
		if _, ok := marks[h[2]]; !ok {
			t.Fatal("precondition-failed object lost its mark")
		}
		if len(marks) != 1 {
			t.Fatalf("marks %v", marks)
		}
	})
	t.Run("403 stops the pass", func(t *testing.T) {
		f, h := setup()
		f.gcs.deleteStatus = map[string]int{name(h[2]): http.StatusForbidden}
		f.run()
		if len(f.gcs.deletes) != 2 || f.gcs.deletes[1] != name(h[2]) {
			t.Fatalf("deletes after refusal: %v", f.gcs.deletes)
		}
		var warns int
		for _, rec := range f.records() {
			if rec["msg"] == "feed object pruning skipped" {
				warns++
				if rec["reason"] != "delete_refused" || rec["status"].(float64) != 403 || rec["deleted"].(float64) != 1 {
					t.Fatalf("warning %v", rec)
				}
			}
			if rec["msg"] == "feed object pruning pass" || rec["level"] == "ERROR" {
				t.Fatalf("unexpected record %v", rec)
			}
		}
		if warns != 1 {
			t.Fatalf("warnings %d", warns)
		}
		if len(f.marks()) != 3 {
			t.Fatalf("marks %v", f.marks())
		}
		if !f.gcs.exists(name(h[1])) || !f.gcs.exists(name(h[0])) || f.gcs.exists(name(h[3])) {
			t.Fatal("unexpected object set after refusal")
		}
	})
	t.Run("500 stops the pass", func(t *testing.T) {
		f, h := setup()
		f.gcs.deleteStatus = map[string]int{name(h[3]): http.StatusInternalServerError}
		f.run()
		if len(f.gcs.deletes) != 1 {
			t.Fatalf("deletes %v", f.gcs.deletes)
		}
		rec := f.record("feed object pruning skipped")
		if rec == nil || rec["reason"] != "delete_refused" || rec["status"].(float64) != 500 {
			t.Fatalf("record %v", rec)
		}
	})
}

func TestObjectPruneGenerationMismatchIsPreconditionFailedAndKept(t *testing.T) {
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	stale := f.object(60 * 24 * time.Hour)
	name := prunePrefix + "/" + stale + ".json"
	f.seedMarks(map[string]time.Time{stale: f.now.Add(-30 * 24 * time.Hour)})
	// Re-create the object between the listing and the delete.
	f.gcs.onList = func() {}
	orig := f.p.objectClient.Transport
	f.p.objectClient = &http.Client{Transport: objectTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodDelete {
			f.gcs.put(name, []byte("replacement"), f.now)
		}
		return orig.RoundTrip(req)
	})}
	f.run()
	f.expectPass(1, 2, 1, 1, 0)
	if !f.gcs.exists(name) {
		t.Fatal("replaced generation was deleted")
	}
}

func TestObjectPruneCapsDeletionsPerPass(t *testing.T) {
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	marks := map[string]time.Time{}
	for i := 0; i < objectPruneMaxDeletes+5; i++ {
		marks[f.object(60*24*time.Hour)] = f.now.Add(-30 * 24 * time.Hour)
	}
	f.seedMarks(marks)
	f.run()
	f.expectPass(1, objectPruneMaxDeletes+6, objectPruneMaxDeletes+5, objectPruneMaxDeletes, objectPruneMaxDeletes)
	if len(f.gcs.deletes) != objectPruneMaxDeletes || len(f.marks()) != 5 {
		t.Fatalf("deletes=%d marks=%d", len(f.gcs.deletes), len(f.marks()))
	}
}

func TestObjectPrunePaginatesListing(t *testing.T) {
	f := newPruneFixture(t)
	f.gcs.pageSize = 2
	var refs []string
	for i := 0; i < 3; i++ {
		h := f.object(60 * 24 * time.Hour)
		refs = append(refs, h)
		f.reference(fmt.Sprintf("output/briefs/r%d.json", i), h)
	}
	stale := f.object(60 * 24 * time.Hour)
	f.seedMarks(map[string]time.Time{stale: f.now.Add(-30 * 24 * time.Hour)})
	f.run()
	f.expectPass(3, 4, 1, 1, 1)
	if f.gcs.lists != 2 {
		t.Fatalf("pages %d", f.gcs.lists)
	}
	for _, h := range refs {
		if !f.gcs.exists(prunePrefix + "/" + h + ".json") {
			t.Fatal("referenced object on a later page deleted")
		}
	}
	listReq := f.gcs.requests[0]
	for _, want := range []string{"maxResults=1000", "prefix=objects%2Fsha256%2F", "fields="} {
		if !strings.Contains(listReq, want) {
			t.Fatalf("list request %q lacks %s", listReq, want)
		}
	}
	if !strings.Contains(f.gcs.requests[1], "pageToken=2") {
		t.Fatalf("second page request %q", f.gcs.requests[1])
	}
}

func TestObjectPruneUsesConfiguredPrefix(t *testing.T) {
	f := newPruneFixture(t)
	f.p.settings.ObjectPrefix = "feed/v2"
	data := []byte(`{"custom":"prefix"}`)
	h := ComputeChecksum(data)
	f.gcs.put("feed/v2/"+h+".json", data, f.now.Add(-60*24*time.Hour))
	f.gcs.put(prunePrefix+"/"+h+".json", data, f.now.Add(-60*24*time.Hour)) // other location, same hash
	f.setFile("output/briefs/2026-12.json", []byte(`{"type":"craftedsignal.feed-object","version":1,"url":"https://storage.googleapis.com/test-feed-bundles/feed/v2/`+h+`.json","sha256":"`+h+`","size":`+strconv.Itoa(len(data))+`}`))
	f.seedMarks(nil)
	f.store.data = nil
	f.run()
	f.expectPass(1, 1, 0, 0, 0)
	if len(f.gcs.deletes) != 0 || !f.gcs.exists(prunePrefix+"/"+h+".json") {
		t.Fatal("prefix handling wrong")
	}
}

func TestObjectPruneIgnoresLargeAndNonJSONBlobs(t *testing.T) {
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	f.setFile("README.md", []byte(`{"type":"craftedsignal.feed-object","broken`))
	f.setFile("big.json", append([]byte(`{"type":"craftedsignal.feed-object","version":9,"pad":"`), bytes.Repeat([]byte("a"), objectPruneMaxPointerBytes)...))
	f.setFile("empty.json", nil)
	f.setFile("plain.json", []byte(`{"hello":"world"}`))
	f.setFile("list.json", []byte(`["a","b"]`))
	f.run()
	f.expectPass(1, 1, 0, 0, 0)
	if got := countRequests(f.repo, "GET git/blobs/"); got != 3 {
		t.Fatalf("fetched %d candidate blobs, want pointer+plain+list", got)
	}
}

func TestObjectPruneSlowPassIsBoundedByDeadline(t *testing.T) {
	old := objectPruneTimeout
	objectPruneTimeout = 100 * time.Millisecond
	defer func() { objectPruneTimeout = old }()
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	f.gcs.block = make(chan struct{})
	started := time.Now()
	f.run()
	if time.Since(started) > 5*time.Second {
		t.Fatalf("pass ignored its deadline: %v", time.Since(started))
	}
	f.expectSkipped("list_failed")
}

type panicStore struct{}

func (panicStore) load() ([]byte, error) { panic("boom") }
func (panicStore) save([]byte) error     { return nil }

func TestObjectPrunePanicIsContained(t *testing.T) {
	f := newPruneFixture(t)
	f.p.pruneStore = panicStore{}
	f.run()
	f.expectSkipped("panic")
}

func publishObjectTestFile(f *pruneFixture, path, content string) error {
	return f.p.withAtomicPublication("test publication", func() error {
		_, err := f.p.putFile(path, &BundleManifest{Version: "1", PublishedAt: "2026-12-20T00:00:00Z", Content: content}, "", "test")
		return err
	})
}

func TestObjectPruneRunsAfterSuccessfulPublicationOnly(t *testing.T) {
	f := newPruneFixture(t)
	// Real uploads: the fake GCS stores payloads with created=now (wall clock),
	// which keeps them protected by age.
	if err := publishObjectTestFile(f, "output/briefs/2026-12.json", strings.Repeat("a", 4096)); err != nil {
		t.Fatal(err)
	}
	if f.repo.refUpdates != 1 || f.gcs.lists != 1 {
		t.Fatalf("refUpdates=%d lists=%d", f.repo.refUpdates, f.gcs.lists)
	}
	if rec := f.record("feed object pruning pass"); rec == nil {
		t.Fatalf("no pass after a successful publication:\n%s", f.logs.String())
	}

	// A failed publication never prunes.
	g := newPruneFixture(t)
	g.repo.failPut = "output/briefs/2026-12.json"
	err := g.p.withAtomicPublication("test publication", func() error {
		_, err := g.p.putFile("output/briefs/2026-12.json", &BundleManifest{Content: "AAAA"}, "", "test")
		if err != nil {
			return err
		}
		return errors.New("later step failed")
	})
	if err == nil || g.gcs.lists != 0 || len(g.gcs.deletes) != 0 {
		t.Fatalf("pruned after a failed publication: err=%v lists=%d", err, g.gcs.lists)
	}
}

func TestObjectPruneNeverRunsInsideAnOpenTransaction(t *testing.T) {
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	f.p.publication = &gitPublication{staged: map[string]stagedGitFile{}, readPaths: map[string]struct{}{}}
	f.run()
	if f.gcs.requestCount() != 0 {
		t.Fatal("pass ran inside an open publication")
	}
	f.p.publication = nil
	// A nested publication inside an outer one prunes once, after the outer commit.
	h := newPruneFixture(t)
	err := h.p.withAtomicPublication("outer", func() error {
		_, err := h.p.putFile("output/briefs/a.json", &BundleManifest{Content: "AAAA"}, "", "x")
		if err != nil {
			return err
		}
		if err := h.p.withAtomicPublication("inner", func() error { return nil }); err != nil {
			return err
		}
		if h.gcs.lists != 0 {
			t.Fatal("pass ran before the outer commit")
		}
		return nil
	})
	if err != nil || h.gcs.lists != 1 {
		t.Fatalf("err=%v lists=%d", err, h.gcs.lists)
	}
}

func TestObjectPruneFailuresNeverChangePublicationResult(t *testing.T) {
	type outcome struct {
		err     error
		files   map[string]string
		updates int
	}
	publish := func(mutate func(*pruneFixture)) outcome {
		f := newPruneFixture(t)
		// The deterministic payload makes both runs commit identical content.
		f.gcs.objects = map[string]*fakeGCSObject{}
		if mutate != nil {
			mutate(f)
		}
		err := publishObjectTestFile(f, "output/briefs/2026-12.json", strings.Repeat("b", 4096))
		files := map[string]string{}
		for path, raw := range f.repo.files {
			files[path] = string(raw)
		}
		return outcome{err, files, f.repo.refUpdates}
	}
	base := publish(func(f *pruneFixture) { f.p.settings.ObjectRetention = 0 })
	if base.err != nil || base.updates != 1 {
		t.Fatalf("baseline %v", base)
	}
	old := objectPruneTimeout
	objectPruneTimeout = 50 * time.Millisecond
	defer func() { objectPruneTimeout = old }()
	for name, mutate := range map[string]func(*pruneFixture){
		"list fails":   func(f *pruneFixture) { f.p.pruneStore = &memPruneStore{}; f.gcs.listStatus = 503 },
		"state broken": func(f *pruneFixture) { f.store.failSave = true },
		"tree broken":  func(f *pruneFixture) { f.repo.truncateTrees = true },
		"panic":        func(f *pruneFixture) { f.p.pruneStore = panicStore{} },
		"slow list": func(f *pruneFixture) {
			orig := f.p.objectClient.Transport
			f.p.objectClient = &http.Client{Transport: objectTransport(func(req *http.Request) (*http.Response, error) {
				if req.Method == http.MethodGet && strings.Contains(req.URL.Path, "/storage/v1/") {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				return orig.RoundTrip(req)
			})}
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := publish(mutate)
			if got.err != nil || got.updates != base.updates || fmt.Sprint(got.files) != fmt.Sprint(base.files) {
				t.Fatalf("publication changed: err=%v updates=%d", got.err, got.updates)
			}
		})
	}
}

func TestObjectPruneEndToEndDeletesSupersededSegmentObject(t *testing.T) {
	f := newPruneFixture(t)
	f.p.pruneClock = nil // real clock: uploads carry real creation times
	f.gcs.generation = 0
	publish := func(content string) {
		t.Helper()
		f.p.pruneLast = time.Time{}
		if err := publishObjectTestFile(f, "output/briefs/2026-12.json", content); err != nil {
			t.Fatal(err)
		}
	}
	publish(strings.Repeat("a", 4096))
	publish(strings.Repeat("c", 4096)) // supersedes the first object
	if len(f.gcs.objects) != 2 {
		t.Fatalf("objects %d", len(f.gcs.objects))
	}
	// Age everything past retention and let the marks mature.
	for _, o := range f.gcs.objects {
		o.created = time.Now().Add(-60 * 24 * time.Hour)
	}
	// Objects this process stored are protected for the retention period, so
	// the first pass after it only marks the superseded object.
	hours := 8 * 24
	f.p.pruneClock = func() time.Time { return time.Now().Add(time.Duration(hours) * time.Hour) }
	publish(strings.Repeat("c", 4096))
	if len(f.gcs.objects) != 2 || len(f.marks()) != 1 {
		t.Fatalf("objects=%d marks=%v", len(f.gcs.objects), f.marks())
	}
	// Daily passes keep the marks valid (no observation gap).
	for hours < 16*24 {
		hours += 23
		publish(strings.Repeat("c", 4096))
	}
	publish(strings.Repeat("c", 4096)) // the mark is now old enough
	if len(f.gcs.objects) != 1 || len(f.gcs.deletes) != 1 {
		t.Fatalf("objects=%d deletes=%v", len(f.gcs.objects), f.gcs.deletes)
	}
	ref := f.repo.files["output/briefs/2026-12.json"]
	for name := range f.gcs.objects {
		if !strings.Contains(string(ref), strings.TrimSuffix(strings.TrimPrefix(name, prunePrefix+"/"), ".json")) {
			t.Fatalf("surviving object %s is not the referenced one: %s", name, ref)
		}
	}
}
