package webpublication

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/feedrenderer"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

type memoryObject struct {
	b   []byte
	gen int64
}
type memoryBackend struct {
	mu           sync.Mutex
	objects      map[string]memoryObject
	next         int64
	beforeWebCAS func() error
	failHead     bool
	holdCAS      bool
}

func (m *memoryBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.objects == nil {
		m.objects = map[string]memoryObject{}
	}
	if r.Method == "POST" {
		name := r.URL.Query().Get("name")
		old := m.objects[name]
		g, _ := strconv.ParseInt(r.URL.Query().Get("ifGenerationMatch"), 10, 64)
		if old.gen != g {
			w.WriteHeader(412)
			return
		}
		if name == "public-catalog/web/head/current.json" {
			if m.beforeWebCAS != nil {
				if err := m.beforeWebCAS(); err != nil {
					w.WriteHeader(500)
					return
				}
			}
			if m.holdCAS {
				w.WriteHeader(500)
				return
			}
		}
		b, _ := io.ReadAll(r.Body)
		m.next++
		m.objects[name] = memoryObject{b, m.next}
		if name == "public-catalog/web/head/current.json" && m.failHead {
			m.failHead = false
			w.WriteHeader(500)
			return
		}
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

type fixture struct {
	c       *Coordinator
	backend *memoryBackend
	store   *feedstore.Store
	db      *storage.DB
	dbPath  string
	trust   Trust
	ctx     context.Context
	t       *testing.T
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	backend := &memoryBackend{}
	srv := httptest.NewServer(backend)
	t.Cleanup(srv.Close)
	store, e := feedstore.NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	if e != nil {
		t.Fatal(e)
	}
	input := []byte("---\ntitle: Public\n---\npublic brief\n")
	entry, e := store.Stage(ctx, feedstore.Feed, "public-input", "text/markdown; charset=utf-8", strings.NewReader(string(input)))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = store.Commit(ctx, feedstore.Feed, nil, 0, feedstore.Operation{ID: "feed-one", PayloadSHA256: strings.Repeat("a", 64)}, nil, []feedstore.Change{{Path: "site/content/briefs/a.md", Entry: &entry}}); e != nil {
		t.Fatal(e)
	}
	head, _, e := store.ReadHead(ctx, feedstore.Feed)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "journal.db")
	db, e := storage.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = db.Close() })
	inv := []SourceFile{{Path: "site/content/briefs/a.md", Entry: entry}}
	trust := Trust{FeedAnchor: head, Source: feedstore.Source{Sequence: head.Sequence, Root: head.Root}, PublicInputs: inv, PublicInventorySHA256: hashJSON(inv), Revision: strings.Repeat("a", 40), Tools: []feedrenderer.File{{Path: "hugo", SHA256: strings.Repeat("b", 64), Size: 12}, {Path: "node", SHA256: strings.Repeat("c", 64), Size: 12}, {Path: "python3", SHA256: strings.Repeat("d", 64), Size: 12}, {Path: "pagefind", SHA256: strings.Repeat("e", 64), Size: 12}}, ProjectInputs: []feedrenderer.File{}}
	c := &Coordinator{Store: store, Journal: db, Policy: policyFor(trust)}
	return &fixture{c, backend, store, db, path, trust, ctx, t}
}
func (f *fixture) prepared(id string, files map[string]string) (feedstore.Ref, error) {
	return f.preparedEdit(id, files, nil)
}
func (f *fixture) preparedEdit(id string, files map[string]string, edit func(*feedrenderer.Report, string)) (feedstore.Ref, error) {
	f.t.Helper()
	a, e := f.db.BeginWebPublicationAttempt(id, hashJSON(f.trust))
	if e != nil {
		return feedstore.Ref{}, e
	}
	captured, e := f.c.capture(f.ctx, f.trust)
	if e != nil {
		return feedstore.Ref{}, e
	}
	dir := f.t.TempDir()
	report := feedrenderer.Report{Schema: "feed-renderer-offline-v1", Clock: a.RenderTime.Format("2006-01-02T15:04:05.999999999Z07:00"), Revision: f.trust.Revision, Inputs: []feedrenderer.File{}, Tools: f.trust.Tools, PreviousState: captured.previousState, RouteState: captured.previousState, Files: []feedrenderer.File{}}
	for _, s := range f.trust.PublicInputs {
		report.Inputs = append(report.Inputs, feedrenderer.File{Path: strings.TrimPrefix(s.Path, "site/"), SHA256: s.Entry.Ref.SHA256, Size: s.Entry.Ref.Size})
	}
	report.Pages = 1
	report.Briefs = 1
	report.NativeOutputs = 1
	report.DiscoverySHA256 = strings.Repeat("d", 64)
	report.MembershipSHA256 = strings.Repeat("e", 64)
	work := filepath.Join(dir, "work")
	project := filepath.Join(work, "project")
	report.Environment = []string{"PATH=" + filepath.Join(work, "bin") + string(filepath.ListSeparator) + filepath.Join(project, "node_modules", ".bin"), "HOME=" + filepath.Join(work, "home"), "TMPDIR=" + filepath.Join(work, "tmp"), "TZ=UTC", "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "CI=true", "GITHUB_SHA=" + report.Revision, "SITE_OUTPUT=" + filepath.Join(project, "public"), "SOURCE_DATE_EPOCH=" + strconv.FormatInt(a.RenderTime.Unix(), 10), "HUGO_CACHEDIR=" + filepath.Join(work, "cache"), "HUGO_MODULE_PROXY=off", "GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local", "GOWORK=off", "npm_config_offline=true", "PYTHONDONTWRITEBYTECODE=1", "GOMAXPROCS=2", "HUGO_NUMWORKERMULTIPLIER=2", "RAYON_NUM_THREADS=2"}

	report.InputSHA256 = hashJSON(report.Inputs)
	for p, b := range files {
		if e = os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0700); e != nil {
			return feedstore.Ref{}, e
		}
		if e = os.WriteFile(filepath.Join(dir, p), []byte(b), 0600); e != nil {
			return feedstore.Ref{}, e
		}
		report.Files = append(report.Files, feedrenderer.File{Path: p, SHA256: hashBytes([]byte(b)), Size: int64(len(b)), MediaType: testMIME(p)})
		report.OutputBytes += int64(len(b))
	}
	sort.Slice(report.Files, func(i, j int) bool { return report.Files[i].Path < report.Files[j].Path })
	if edit != nil {
		edit(&report, dir)
	}
	return f.c.prepareReport(f.ctx, a, f.trust, captured, report, dir)
}
func testMIME(p string) string {
	if strings.HasSuffix(p, ".css") {
		return "text/css; charset=utf-8"
	}
	if strings.HasSuffix(p, ".html") {
		return "text/html; charset=utf-8"
	}
	if strings.HasSuffix(p, ".js") {
		return "text/javascript; charset=utf-8"
	}
	if strings.Contains(p, ".pf_") {
		return "application/octet-stream"
	}
	return "text/plain; charset=utf-8"
}
func (f *fixture) load(ref feedstore.Ref) Recipe {
	f.t.Helper()
	_, b, e := f.store.ReadWebControl(f.ctx, ref.SHA256)
	if e != nil {
		f.t.Fatal(e)
	}
	var r Recipe
	if e = json.Unmarshal(b, &r); e != nil {
		f.t.Fatal(e)
	}
	return r
}

func TestPrepareSealsExactPrivateRecipeBeforeCAS(t *testing.T) {
	f := newFixture(t)
	ref, e := f.prepared("one", map[string]string{"index.html": "fresh"})
	if e != nil {
		t.Fatal(e)
	}
	a, e := f.db.LoadPublicationAttempt("web", "one")
	if e != nil || a.State != "sealed" || len(a.Plan) > 256 || a.Digest != ref.SHA256 {
		t.Fatalf("compact sealed journal %+v %v", a, e)
	}
	if _, _, e = f.store.ReadHead(f.ctx, feedstore.Web); e != feedstore.ErrNotFound {
		t.Fatalf("prepare changed head: %v", e)
	}
	r := f.load(ref)
	if len(r.Desired) != 1 || r.Desired[0].Path != "index.html" || r.Report.Clock != a.RenderTime.Format("2006-01-02T15:04:05.999999999Z07:00") {
		t.Fatal("wrong frozen recipe")
	}
	f.backend.beforeWebCAS = func() error {
		a, e := f.db.LoadPublicationAttempt("web", "one")
		if e != nil || a == nil || a.State != "unknown" {
			return fmt.Errorf("unsealed CAS")
		}
		return nil
	}
	out, e := f.c.PublishPrepared(f.ctx, "one")
	if e != nil || out.Status != "committed" {
		t.Fatalf("publish %+v %v", out, e)
	}
}

func TestMaterializeExactPinnedPublicInventory(t *testing.T) {
	f := newFixture(t)
	dest := filepath.Join(t.TempDir(), "materialized")
	if e := f.c.Materialize(f.ctx, f.trust, dest); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(filepath.Join(dest, "content/briefs/a.md"))
	if e != nil || !strings.Contains(string(b), "public brief") {
		t.Fatal("missing exact Markdown")
	}
	bad := f.trust
	bad.PublicInputs = append([]SourceFile(nil), bad.PublicInputs...)
	bad.PublicInputs[0].Entry.Ref.SHA256 = strings.Repeat("c", 64)
	bad.PublicInventorySHA256 = hashJSON(bad.PublicInputs)
	if e = f.c.Materialize(f.ctx, bad, filepath.Join(t.TempDir(), "bad")); e == nil {
		t.Fatal("forged accepted entry accepted")
	}
	bad = f.trust
	bad.PublicInputs = nil
	bad.PublicInventorySHA256 = hashJSON(bad.PublicInputs)
	if e = f.c.Materialize(f.ctx, bad, filepath.Join(t.TempDir(), "omitted")); e == nil {
		t.Fatal("partial inventory accepted")
	}
}

func TestRejectWrongFeedAncestorBeforeWebMutation(t *testing.T) {
	f := newFixture(t)
	bad := f.trust
	bad.FeedAnchor.Root.SHA256 = strings.Repeat("d", 64)
	if _, e := f.c.capture(f.ctx, bad); e == nil {
		t.Fatal("wrong anchor accepted")
	}
	h, g, _ := f.store.ReadHead(f.ctx, feedstore.Feed)
	if _, e := f.store.Commit(f.ctx, feedstore.Feed, &h, g, feedstore.Operation{ID: "feed-two", PayloadSHA256: strings.Repeat("e", 64)}, nil, nil); e != nil {
		t.Fatal(e)
	}
	bad = f.trust
	bad.Source.Sequence = 2
	if _, e := f.c.capture(f.ctx, bad); e == nil {
		t.Fatal("wrong source sequence accepted")
	}
}
