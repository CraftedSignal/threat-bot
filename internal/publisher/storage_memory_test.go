package publisher

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

// diskPublicationGCS streams remote bodies onto disk. Memory observations therefore
// measure the real client, not the accumulated artifact bodies of an in-memory fake.
type diskPublicationGCS struct {
	mu       sync.Mutex
	dir      string
	objects  map[string]publicationObject
	next     int64
	observe  bool
	retained uint64
}

func (m *diskPublicationGCS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.Method == http.MethodPost {
		name := r.URL.Query().Get("name")
		old := m.objects[name]
		want, _ := strconv.ParseInt(r.URL.Query().Get("ifGenerationMatch"), 10, 64)
		if old.gen != want {
			w.WriteHeader(412)
			return
		}
		if m.observe && strings.HasSuffix(name, "head/current.json") {
			runtime.GC()
			var mem runtime.MemStats
			runtime.ReadMemStats(&mem)
			m.retained = mem.HeapAlloc
		}
		m.next++
		filename := filepath.Join(m.dir, strconv.FormatInt(m.next, 10))
		f, err := os.OpenFile(filename, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		_, err = io.Copy(f, r.Body)
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			http.Error(w, "disk write", 500)
			return
		}
		m.objects[name] = publicationObject{[]byte(filename), m.next}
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
		f, e := os.Open(string(o.b))
		if e != nil {
			http.Error(w, "disk read", 500)
			return
		}
		defer f.Close()
		_, _ = io.Copy(w, f)
		return
	}
	fmt.Fprintf(w, `{"generation":"%d"}`, o.gen)
}

func TestStorageProductionShapedRefreshBoundedClientMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("production-shaped disk HTTP workload")
	}
	p, _, _, _ := storagePublisherFixture(t)
	remote := &diskPublicationGCS{dir: t.TempDir(), objects: map[string]publicationObject{}}
	srv := httptest.NewServer(remote)
	defer srv.Close()
	store, err := feedstore.NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	p.feedStore = store
	ctx := context.Background()
	manifest := NewSegmentManifest()
	manifest.Version = "1"
	changes := make([]feedstore.Change, 0, 30)
	totalBytes := int64(0)
	largest := 0
	count := 0
	for i := 0; i < 29; i++ {
		month := time.Date(2023, time.Month(1+i), 1, 0, 0, 0, 0, time.UTC).Format("2006-01")
		// 19,488 briefs, 29 envelopes, approximately 167MiB total and 25.7MiB largest.
		bytesPerBrief := 5400
		if i == 0 {
			bytesPerBrief = 29600
		}
		content := &SegmentContent{Briefs: make([]BundleBrief, 672)}
		for j := range content.Briefs {
			score, pct := 0.9, 0.99
			if j%3 == 0 {
				score, pct = 0.1, 0.5
			}
			content.Briefs[j] = BundleBrief{ID: fmt.Sprintf("memory-%02d-%04d", i, j), PublishedAt: month + "-01T00:00:00Z", Content: strings.Repeat("x", bytesPerBrief), CVEs: []BundleCVE{{ID: "CVE-2026-1234", EPSS: score, EPSSPercentile: pct}}}
			count++
		}
		env, e := EncryptSegment(content, "1", "2026-12-12T00:00:00Z", p.publicKey)
		if e != nil {
			t.Fatal(e)
		}
		wire, _ := json.Marshal(env)
		entry, e := store.Stage(ctx, feedstore.Feed, "encrypted-envelope", "application/json", strings.NewReader(string(wire)))
		if e != nil {
			t.Fatal(e)
		}
		name := segmentPath(month)
		changes = append(changes, feedstore.Change{Path: "output/" + name, Entry: &entry})
		manifest.Segments = append(manifest.Segments, SegmentEntry{Path: name, Checksum: entry.Ref.SHA256, BriefCount: len(content.Briefs)})
		totalBytes += int64(len(wire))
		if len(wire) > largest {
			largest = len(wire)
		}
	}
	wire, _ := json.Marshal(manifest)
	entry, err := store.Stage(ctx, feedstore.Feed, "feed-metadata", "application/json", strings.NewReader(string(wire)))
	if err != nil {
		t.Fatal(err)
	}
	changes = append(changes, feedstore.Change{Path: manifestPath, Entry: &entry})
	if _, err = store.Commit(ctx, feedstore.Feed, nil, 0, feedstore.Operation{ID: "seed-memory", PayloadSHA256: strings.Repeat("a", 64)}, nil, changes); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	remote.mu.Lock()
	remote.observe = true
	remote.mu.Unlock()
	var peak atomic.Uint64
	peak.Store(before.HeapAlloc)
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		ticker := time.NewTicker(2 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				for old := peak.Load(); m.HeapAlloc > old && !peak.CompareAndSwap(old, m.HeapAlloc); old = peak.Load() {
				}
			}
		}
	}()
	cache := epssCacheServing(t, "#model_version:v2025.03.14\ncve,epss,percentile\nCVE-2026-1234,0.9,0.99\n")
	err = p.RefreshEPSS(cache, scraper.NewKEVCatalog(), EPSSRefreshConfig{MinScoreDelta: 0.01}, p.logger)
	close(done)
	<-finished
	if err != nil {
		t.Fatal(err)
	}
	remote.mu.Lock()
	retained := remote.retained
	remote.mu.Unlock()
	t.Logf("client memory (disk HTTP server; HeapAlloc sampled every 2ms): briefs=%d segments=29 total_envelopes=%d largest=%d baseline=%d peak=%d retained_at_CAS_after_GC=%d retained_delta=%d", count, totalBytes, largest, before.HeapAlloc, peak.Load(), retained, int64(retained)-int64(before.HeapAlloc))
	if retained > before.HeapAlloc+uint64(2*largest) {
		t.Fatalf("operation retains staged body volume: baseline=%d retained=%d largest=%d", before.HeapAlloc, retained, largest)
	}
}

func TestStorageMarkdownCallbacksDoNotRetainPaidBodies(t *testing.T) {
	p, _, _, _ := storagePublisherFixture(t)
	remote := &diskPublicationGCS{dir: t.TempDir(), objects: map[string]publicationObject{}}
	srv := httptest.NewServer(remote)
	defer srv.Close()
	store, err := feedstore.NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	p.feedStore = store
	stop := fmt.Errorf("measured callback retention")
	err = p.withAtomicPublication("callback memory", func() error {
		runtime.GC()
		var before runtime.MemStats
		runtime.ReadMemStats(&before)
		for i := 0; i < 48; i++ {
			b, err := ParseBriefYAML(outboxBriefYAML(fmt.Sprintf("callback-%d", i), "Security advisory"))
			if err != nil {
				return err
			}
			b.Content = strings.Replace(b.Content, "This security notice", strings.Repeat("Safe analyst context. ", 12000)+"This security notice", 1)
			if err = p.publishBriefMarkdown(*b); err != nil {
				return err
			}
		}
		runtime.GC()
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		t.Logf("48 Markdown callbacks: baseline=%d retained=%d delta=%d", before.HeapAlloc, after.HeapAlloc, int64(after.HeapAlloc)-int64(before.HeapAlloc))
		if after.HeapAlloc > before.HeapAlloc+4<<20 {
			t.Fatalf("publication callbacks retain entire paid body history: baseline=%d retained=%d", before.HeapAlloc, after.HeapAlloc)
		}
		return stop
	})
	if err != stop {
		t.Fatal(err)
	}
}

func TestStorageManySTIXAliasesShareBoundedSpool(t *testing.T) {
	p, _, _, _ := storagePublisherFixture(t)
	remote := &diskPublicationGCS{dir: t.TempDir(), objects: map[string]publicationObject{}}
	srv := httptest.NewServer(remote)
	defer srv.Close()
	store, err := feedstore.NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	p.feedStore = store
	stop := fmt.Errorf("measured aliases")
	err = p.withAtomicPublication("many aliases", func() error {
		runtime.GC()
		var before runtime.MemStats
		runtime.ReadMemStats(&before)
		body := []byte(`{"type":"bundle","objects":[],"description":"` + strings.Repeat("x", 8<<20) + `"}`)
		for i := 0; i < 32; i++ {
			month := time.Date(2023, time.Month(1+i), 1, 0, 0, 0, 0, time.UTC).Format("2006-01")
			if _, e := p.stageStorageFile("site/static/stix/"+month+".json", body); e != nil {
				return e
			}
		}
		files, e := os.ReadDir(p.storageTx.spoolDir)
		if e != nil {
			return e
		}
		if len(files) != 1 {
			t.Fatalf("32 aliases retained %d spool bodies", len(files))
		}
		got, _, e := p.storageRead("site/static/stix/2023-01.json")
		if e != nil || len(got) != len(body) {
			t.Fatalf("alias read %d %v", len(got), e)
		}
		runtime.GC()
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		t.Logf("32 STIX aliases /8MiB body: baseline=%d retained=%d delta=%d spool_files=%d", before.HeapAlloc, after.HeapAlloc, int64(after.HeapAlloc)-int64(before.HeapAlloc), len(files))
		if after.HeapAlloc > before.HeapAlloc+4<<20 {
			t.Fatalf("aliases retain byte clones: baseline=%d retained=%d", before.HeapAlloc, after.HeapAlloc)
		}
		return stop
	})
	if err != stop {
		t.Fatal(err)
	}
}
