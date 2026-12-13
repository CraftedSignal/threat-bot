package webpublication

import (
	"context"
	"errors"
	"fmt"
	"github.com/craftedsignal/threat-bot/internal/feedreader"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/feedrenderer"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

func (f *fixture) newJournal() {
	f.t.Helper()
	db, e := storage.Open(filepath.Join(f.t.TempDir(), "new.db"))
	if e != nil {
		f.t.Fatal(e)
	}
	f.t.Cleanup(func() { _ = db.Close() })
	f.db = db
	f.c.Journal = db
}

type failJournal struct {
	Journal
	seal, receipt bool
}

func (j *failJournal) SealPublicationAttempt(id string, p []byte, d string) error {
	if j.seal {
		j.seal = false
		return fmt.Errorf("local seal unavailable")
	}
	return j.Journal.SealPublicationAttempt(id, p, d)
}
func (j *failJournal) ConfirmPublicationAttempt(id string, p []byte) error {
	if j.receipt {
		j.receipt = false
		return fmt.Errorf("local receipt unavailable")
	}
	return j.Journal.ConfirmPublicationAttempt(id, p)
}

func TestResumeNewJournalBeforeFenceUsesSealedRecipe(t *testing.T) {
	f := newFixture(t)
	ref, e := f.prepared("one", map[string]string{"index.html": "first"})
	if e != nil {
		t.Fatal(e)
	}
	before := f.load(ref)
	f.newJournal()
	out, e := f.c.Resume(f.ctx, "one")
	if e != nil || out.Status != "committed" {
		t.Fatalf("resume %+v %v", out, e)
	}
	a, e := f.db.LoadPublicationAttempt("web", "one")
	if e != nil || a.State != "complete" || a.Digest != ref.SHA256 || a.RenderTime.Format("2006-01-02T15:04:05.999999999Z07:00") != before.Report.Clock {
		t.Fatalf("changed recipe/time: %+v %v", a, e)
	}
	root, e := f.store.ReadRoot(f.ctx, feedstore.Web, out.Root)
	if e != nil || root.Operation.ID != "one" || root.Operation.PayloadSHA256 != ref.SHA256 {
		t.Fatal("wrong frozen operation")
	}
}

func TestResumeNewJournalAfterFenceAndLostResponse(t *testing.T) {
	for _, mode := range []string{"fenced-unsent", "lost-response", "receipt-failed"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			ref, e := f.prepared("one", map[string]string{"index.html": "first"})
			if e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "fenced-unsent":
				f.backend.holdCAS = true
			case "lost-response":
				f.backend.failHead = true
			case "receipt-failed":
				f.c.Journal = &failJournal{Journal: f.db, receipt: true}
			}
			first, e := f.c.PublishPrepared(f.ctx, "one")
			if !errors.Is(e, feedstore.ErrUnknown) {
				t.Fatalf("want unknown %+v %v", first, e)
			}
			f.backend.mu.Lock()
			f.backend.holdCAS = false
			f.backend.mu.Unlock()
			f.newJournal()
			out, e := f.c.Resume(f.ctx, "one")
			if e != nil || out.Root != first.Root || out.Sequence != 1 {
				t.Fatalf("exact resume %+v => %+v %v", first, out, e)
			}
			a, e := f.db.LoadPublicationAttempt("web", "one")
			if e != nil || a.State != "complete" || a.Digest != ref.SHA256 {
				t.Fatalf("receipt %+v %v", a, e)
			}
			again, e := f.c.Resume(f.ctx, "one")
			if e != nil || again != out {
				t.Fatalf("terminal retry %+v %v", again, e)
			}
		})
	}
}

func TestResumeRepairsLocalSealFailureWithoutNewRender(t *testing.T) {
	f := newFixture(t)
	f.c.Journal = &failJournal{Journal: f.db, seal: true}
	if _, e := f.prepared("one", map[string]string{"index.html": "first"}); e == nil {
		t.Fatal("expected local seal failure")
	}
	a, _ := f.db.LoadPublicationAttempt("web", "one")
	if a.State != "preparing" {
		t.Fatal("fixture not preparing")
	}
	if _, e := f.c.Resume(f.ctx, "one"); e != nil {
		t.Fatalf("sealed remote recipe should repair local journal: %v", e)
	}
}

func TestMissingCorruptOperationAndRecipeHold(t *testing.T) {
	for _, target := range []string{"binding-missing", "binding-corrupt", "recipe-missing", "recipe-corrupt"} {
		t.Run(target, func(t *testing.T) {
			f := newFixture(t)
			ref, e := f.prepared("one", map[string]string{"index.html": "fresh"})
			if e != nil {
				t.Fatal(e)
			}
			f.backend.mu.Lock()
			for name, obj := range f.backend.objects {
				binding := strings.Contains(name, "private-control/web-publication/operations/")
				recipe := strings.HasSuffix(name, "/"+ref.SHA256+".json")
				if (strings.HasPrefix(target, "binding") && binding) || (strings.HasPrefix(target, "recipe") && recipe) {
					if strings.HasSuffix(target, "missing") {
						delete(f.backend.objects, name)
					} else {
						obj.b = []byte(`{"broken":true}`)
						f.backend.objects[name] = obj
					}
				}
			}
			f.backend.mu.Unlock()
			if _, e = f.c.Resume(f.ctx, "one"); e == nil {
				t.Fatal("missing/corrupt durable evidence accepted")
			}
			if _, _, e = f.store.ReadHead(f.ctx, feedstore.Web); e != feedstore.ErrNotFound {
				t.Fatal("held attempt mutated Web")
			}
		})
	}
}

func TestStaleBaseCannotReplaceAnotherWriter(t *testing.T) {
	f := newFixture(t)
	if _, e := f.prepared("one", map[string]string{"index.html": "prepared"}); e != nil {
		t.Fatal(e)
	}
	out, e := f.store.Commit(f.ctx, feedstore.Web, nil, 0, feedstore.Operation{ID: "foreign", PayloadSHA256: strings.Repeat("d", 64)}, &f.trust.Source, []feedstore.Change{{Path: "index.html", Data: []byte("other"), Kind: "rendered-asset", MediaType: "text/html; charset=utf-8"}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.c.Resume(f.ctx, "one"); !errors.Is(e, feedstore.ErrConflict) {
		t.Fatalf("stale base: %v", e)
	}
	head, _, _ := f.store.ReadHead(f.ctx, feedstore.Web)
	if head.Root != out.Root {
		t.Fatal("stale attempt changed head")
	}
}

func TestPrepareRejectsOutputBytesMIMEAndUnreportedFiles(t *testing.T) {
	for _, mode := range []string{"hash", "size", "mime", "extra", "symlink", "state"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			_, e := f.preparedEdit("bad", map[string]string{"index.html": "fresh"}, func(r *feedrenderer.Report, dir string) {
				switch mode {
				case "hash":
					r.Files[0].SHA256 = strings.Repeat("f", 64)
				case "size":
					r.Files[0].Size++
					r.OutputBytes++
				case "mime":
					r.Files[0].MediaType = "text/plain"
				case "extra":
					_ = os.WriteFile(filepath.Join(dir, "extra"), []byte("extra"), 0600)
				case "symlink":
					_ = os.Remove(filepath.Join(dir, "index.html"))
					_ = os.Symlink("/etc/hosts", filepath.Join(dir, "index.html"))
				case "state":
					r.PreviousState.Owners = []feedrenderer.RouteOwner{{BasePath: "tags/old/index.html", Path: "/tags/old"}}
				}
			})
			if e == nil {
				t.Fatal("invalid output/report accepted")
			}
			if _, _, e = f.store.ReadHead(f.ctx, feedstore.Web); e != feedstore.ErrNotFound {
				t.Fatal("invalid output mutated Web")
			}
		})
	}
}

func TestFreezeSelectsActualCanonicalHeadAndRejectsAlienAnchor(t *testing.T) {
	f := newFixture(t)
	h, g, _ := f.store.ReadHead(f.ctx, feedstore.Feed)
	if _, e := f.store.Commit(f.ctx, feedstore.Feed, &h, g, feedstore.Operation{ID: "feed-next", PayloadSHA256: strings.Repeat("f", 64)}, nil, nil); e != nil {
		t.Fatal(e)
	}
	frozen, e := f.c.FreezeSource(f.ctx, f.c.Policy)
	if e != nil || frozen.Source.Sequence != 2 || frozen.Source.Root == f.trust.Source.Root {
		t.Fatalf("did not select actual head %+v %v", frozen.Source, e)
	}
	bad := f.c.Policy
	bad.FeedAnchor.Root.SHA256 = strings.Repeat("e", 64)
	if _, e = f.c.FreezeSource(f.ctx, bad); e == nil {
		t.Fatal("alien anchor accepted")
	}
	// An operation already sealed must be detected before touching invalid build paths.
	if _, e = f.prepared("one", map[string]string{"index.html": "fresh"}); e != nil {
		t.Fatal(e)
	}
	if _, e = f.c.Prepare(context.Background(), PrepareInputs{ID: "one"}); e == nil || !strings.Contains(e.Error(), "already sealed") {
		t.Fatalf("retried build before checking durable operation: %v", e)
	}
}

func TestMissingOutputBytesHoldBeforeAndAfterFence(t *testing.T) {
	for _, fenced := range []bool{false, true} {
		t.Run(fmt.Sprint(fenced), func(t *testing.T) {
			f := newFixture(t)
			ref, e := f.prepared("one", map[string]string{"index.html": "fresh"})
			if e != nil {
				t.Fatal(e)
			}
			if fenced {
				f.backend.holdCAS = true
				if _, e = f.c.Resume(f.ctx, "one"); !errors.Is(e, feedstore.ErrUnknown) {
					t.Fatal(e)
				}
				f.backend.holdCAS = false
			}
			r := f.load(ref)
			f.backend.mu.Lock()
			delete(f.backend.objects, "public-catalog/web/objects/sha256/"+r.Desired[0].Entry.Ref.SHA256)
			f.backend.mu.Unlock()
			if _, e = f.c.Resume(f.ctx, "one"); e == nil {
				t.Fatal("missing candidate bytes accepted")
			}
			if _, _, e = f.store.ReadHead(f.ctx, feedstore.Web); e != feedstore.ErrNotFound {
				t.Fatal("corrupt candidate changed head")
			}
		})
	}
}

func TestConflictingPreparersCannotRetargetKnownOperation(t *testing.T) {
	f := newFixture(t)
	ref, e := f.prepared("one", map[string]string{"index.html": "first"})
	if e != nil {
		t.Fatal(e)
	}
	f.newJournal()
	if _, e = f.prepared("one", map[string]string{"index.html": "different"}); !errors.Is(e, feedstore.ErrOperation) {
		t.Fatalf("expected immutable op conflict: %v", e)
	}
	binding, e := f.store.ReadWebOperation(f.ctx, "one")
	if e != nil || binding.Recipe != ref {
		t.Fatal("original operation was retargeted")
	}
	// The conflicting local preparing row must not be repaired to another clock.
	if _, e = f.c.Resume(f.ctx, "one"); e == nil {
		t.Fatal("conflicting local frozen identity accepted")
	}
	f.newJournal()
	if _, e = f.c.Resume(f.ctx, "one"); e != nil {
		t.Fatal(e)
	}
}

func TestSourceBytesMissingAfterSealHoldsRecovery(t *testing.T) {
	f := newFixture(t)
	if _, e := f.prepared("one", map[string]string{"index.html": "fresh"}); e != nil {
		t.Fatal(e)
	}
	f.backend.mu.Lock()
	for name := range f.backend.objects {
		if strings.HasPrefix(name, "public-catalog/feed/objects/") {
			delete(f.backend.objects, name)
		}
	}
	f.backend.mu.Unlock()
	if _, e := f.c.Resume(f.ctx, "one"); e == nil {
		t.Fatal("unavailable pinned public source bytes accepted on resume")
	}
	if _, _, e := f.store.ReadHead(f.ctx, feedstore.Web); e != feedstore.ErrNotFound {
		t.Fatal("missing source bytes mutated Web")
	}
}

type alteredReceiptJournal struct{ Journal }

func (j alteredReceiptJournal) LoadPublicationAttempt(n, id string) (*storage.PublicationAttempt, error) {
	a, e := j.Journal.LoadPublicationAttempt(n, id)
	if a != nil {
		copy := *a
		copy.Receipt = []byte(`{"recipe":{"sha256":"bad","size":1},"outcome":{"Status":"committed","Root":{"sha256":"bad","size":1},"Sequence":1}}`)
		a = &copy
	}
	return a, e
}
func TestCorruptTerminalReceiptAndChangedFixedPolicyHold(t *testing.T) {
	f := newFixture(t)
	if _, e := f.prepared("one", map[string]string{"index.html": "first"}); e != nil {
		t.Fatal(e)
	}
	out, e := f.c.Resume(f.ctx, "one")
	if e != nil {
		t.Fatal(e)
	}
	f.c.Journal = alteredReceiptJournal{Journal: f.db}
	if _, e = f.c.Resume(f.ctx, "one"); e == nil {
		t.Fatal("corrupt terminal receipt accepted")
	}
	f.c.Journal = f.db
	f.c.Policy.Revision = "unaccepted-new-revision"
	if _, e = f.c.Resume(f.ctx, "one"); e == nil {
		t.Fatal("authority retargeted by configuration drift")
	}
	h, _, _ := f.store.ReadHead(f.ctx, feedstore.Web)
	if h.Root != out.Root {
		t.Fatal("held terminal operation changed head")
	}
}

func TestPublicReaderCannotExposePrivateRecipeOrOperation(t *testing.T) {
	f := newFixture(t)
	ref, e := f.prepared("one", map[string]string{"index.html": "first"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.c.Resume(f.ctx, "one"); e != nil {
		t.Fatal(e)
	}
	handler, e := feedreader.New(f.store, "https://feed.example.test", nil)
	if e != nil {
		t.Fatal(e)
	}
	paths := []string{"/private-control/web-publication/recipes/sha256/" + ref.SHA256 + ".json", "/private-control/web-publication/operations/sha256/" + hashBytes([]byte("one")) + ".json"}
	f.backend.mu.Lock()
	for name := range f.backend.objects {
		if strings.HasPrefix(name, "private-control/web-publication/chunks/") {
			paths = append(paths, "/"+name)
			break
		}
	}
	f.backend.mu.Unlock()
	for _, path := range paths {
		request := httptest.NewRequest("GET", path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != 404 {
			t.Errorf("private object path %s status %d", path, response.Code)
		}
		if strings.Contains(response.Body.String(), "web-publication-v1") {
			t.Fatal("private recipe bytes leaked")
		}
	}
}
