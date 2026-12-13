package webpublication

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/feedrenderer"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

func TestCompleteDesiredSetDeletesOldHTMLAndRetainsOnlyHashedAssets(t *testing.T) {
	f := newFixture(t)
	css := "css/main.min." + strings.Repeat("a", 96) + ".css"
	fragment := "pagefind/fragment/en_487b947.pf_fragment"
	oldFiles := map[string]string{"gone/index.html": "old HTML", "index.html": "first", css: "body{color:red}", fragment: "old opaque fragment", "pagefind/pagefind.js": "mutable", "pagefind/foreign.pf_fragment": "foreign", "arbitrary.dat": "arbitrary"}
	// Binary Pagefind artifacts have octet-stream MIME in the pinned generator.
	// Exact fixture bytes here use gzip magic to match renderer sniffing where needed.
	if _, e := f.prepared("first", oldFiles); e != nil {
		t.Fatal(e)
	}
	first, e := f.c.PublishPrepared(f.ctx, "first")
	if e != nil {
		t.Fatal(e)
	}
	// A new coordinator has no prior local journal at all.
	f.newJournal()
	secondRef, e := f.prepared("second", map[string]string{"index.html": "second"})
	if e != nil {
		t.Fatal(e)
	}
	r := f.load(secondRef)
	if len(r.Desired) != 3 {
		t.Fatalf("desired paths %+v", r.Desired)
	}
	deleted := strings.Join(r.Deleted, "|")
	for _, p := range []string{"gone/index.html", "pagefind/pagefind.js", "pagefind/foreign.pf_fragment", "arbitrary.dat"} {
		if !strings.Contains(deleted, p) {
			t.Errorf("missing explicit deletion %s", p)
		}
	}
	out, e := f.c.PublishPrepared(f.ctx, "second")
	if e != nil {
		t.Fatal(e)
	}
	tree, e := f.store.Walk(f.ctx, feedstore.Web, out.Root, 100)
	if e != nil || len(tree) != 3 {
		t.Fatalf("tree %+v %v", tree, e)
	}
	for _, p := range []string{css, fragment} {
		before, b, e := f.store.Resolve(f.ctx, feedstore.Web, first.Root, p)
		if e != nil {
			t.Fatal(e)
		}
		after, a, e := f.store.Resolve(f.ctx, feedstore.Web, out.Root, p)
		if e != nil || before != after || string(a) != string(b) {
			t.Fatalf("old URL changed %s %v", p, e)
		}
	}
}

func TestHashedURLConflictAndCorruptPriorAssetHold(t *testing.T) {
	for _, mode := range []string{"changed-fresh", "corrupt-old"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			css := "css/main.min." + strings.Repeat("a", 96) + ".css"
			if _, e := f.prepared("first", map[string]string{"index.html": "one", css: "old"}); e != nil {
				t.Fatal(e)
			}
			first, e := f.c.PublishPrepared(f.ctx, "first")
			if e != nil {
				t.Fatal(e)
			}
			next := map[string]string{"index.html": "two"}
			if mode == "changed-fresh" {
				next[css] = "new"
			} else {
				old, _, _ := f.store.Resolve(f.ctx, feedstore.Web, first.Root, css)
				f.backend.mu.Lock()
				name := "public-catalog/web/objects/sha256/" + old.Ref.SHA256
				obj := f.backend.objects[name]
				obj.b = []byte("corrupt")
				f.backend.objects[name] = obj
				f.backend.mu.Unlock()
			}
			if _, e = f.prepared("second", next); e == nil {
				t.Fatal("asset identity/integrity failure accepted")
			}
			head, _, _ := f.store.ReadHead(f.ctx, feedstore.Web)
			if head.Root != first.Root {
				t.Fatal("bad retention mutated Web")
			}
		})
	}
}

func TestPreviousRootRequiresCompleteVerifiedRecipeAndPreservesTombstones(t *testing.T) {
	f := newFixture(t)
	if _, e := f.preparedEdit("first", map[string]string{"index.html": "one"}, func(r *feedrenderer.Report, _ string) {
		r.RouteState.Owners = []feedrenderer.RouteOwner{{BasePath: "tags/orphan/index.html", Path: "/tags/orphan"}}
	}); e != nil {
		t.Fatal(e)
	}
	first, e := f.c.PublishPrepared(f.ctx, "first")
	if e != nil {
		t.Fatal(e)
	}
	f.newJournal()
	ref, e := f.prepared("second", map[string]string{"index.html": "two"})
	if e != nil {
		t.Fatal(e)
	}
	r := f.load(ref)
	if len(r.Report.PreviousState.Owners) != 1 || len(r.Report.RouteState.Owners) != 1 || r.Report.RouteState.Owners[0].Path != "/tags/orphan" {
		t.Fatal("orphan ownership was lost")
	}
	// Neither valid route JSON nor arbitrary remote root metadata replaces exact
	// private report/output provenance.
	root, e := f.store.ReadRoot(f.ctx, feedstore.Web, first.Root)
	if e != nil {
		t.Fatal(e)
	}
	f.backend.mu.Lock()
	for name := range f.backend.objects {
		if strings.HasSuffix(name, "/"+root.Operation.PayloadSHA256+".json") {
			delete(f.backend.objects, name)
		}
	}
	f.backend.mu.Unlock()
	if _, e = f.c.Resume(f.ctx, "second"); e == nil {
		t.Fatal("missing prior recipe accepted")
	}
}

func TestRouteTombstoneLossCannotBeSealed(t *testing.T) {
	f := newFixture(t)
	if _, e := f.preparedEdit("first", map[string]string{"index.html": "one"}, func(r *feedrenderer.Report, _ string) {
		r.RouteState.Owners = []feedrenderer.RouteOwner{{BasePath: "tags/orphan/index.html", Path: "/tags/orphan"}}
	}); e != nil {
		t.Fatal(e)
	}
	if _, e := f.c.PublishPrepared(f.ctx, "first"); e != nil {
		t.Fatal(e)
	}
	if _, e := f.preparedEdit("second", map[string]string{"index.html": "two"}, func(r *feedrenderer.Report, _ string) { r.RouteState.Owners = []feedrenderer.RouteOwner{} }); e == nil {
		t.Fatal("lost tombstone accepted")
	}
}

func TestFreshReportCannotContainAncestorPathAliases(t *testing.T) {
	f := newFixture(t)
	_, e := f.preparedEdit("bad", map[string]string{"index.html": "one"}, func(r *feedrenderer.Report, dir string) {
		r.Files[0].Path = "../index.html"
		_ = os.WriteFile(filepath.Join(dir, "extra"), []byte("x"), 0600)
	})
	if e == nil {
		t.Fatal("path escape accepted")
	}
}

func TestPinnedRetainedAssetGrammar(t *testing.T) {
	valid := []string{"pagefind/filter/en_1e8f213.pf_filter", "pagefind/fragment/en_487b947.pf_fragment", "pagefind/index/en_104da19.pf_index", "pagefind/pagefind.en_67c17a9731.pf_meta"}
	for _, p := range valid {
		if !retainedAsset(p, "application/octet-stream") {
			t.Errorf("reviewed hashed Pagefind path rejected %s", p)
		}
	}
	for _, p := range []string{"pagefind/pagefind.js", "pagefind/pagefind-ui.js", "pagefind/pagefind.en.wasm", "pagefind/fragment/fr_487b947.pf_fragment", "pagefind/fragment/en_487b947X.pf_fragment", "pagefind/fragment/en_487b947.pf_fragment/foreign", "pagefind/fragment/../en_487b947.pf_fragment", "pagefind/fragment/en_487b947.html"} {
		if retainedAsset(p, "application/octet-stream") {
			t.Errorf("mutable or foreign path admitted %s", p)
		}
	}
}

func TestGzipPagefindFilterRetainsExactReviewedHashedURL(t *testing.T) {
	f := newFixture(t)
	var b bytes.Buffer
	g := gzip.NewWriter(&b)
	if _, err := g.Write([]byte("synthetic filter fixture")); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	path := "pagefind/filter/en_bd1dd5b.pf_filter"
	_, err := f.preparedEdit("first", map[string]string{"index.html": "one", path: b.String()}, func(r *feedrenderer.Report, _ string) {
		for i := range r.Files {
			if r.Files[i].Path == path {
				r.Files[i].MediaType = "application/x-gzip"
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	first, err := f.c.Resume(f.ctx, "first")
	if err != nil {
		t.Fatal(err)
	}
	f.newJournal()
	if _, err := f.prepared("second", map[string]string{"index.html": "two"}); err != nil {
		t.Fatal(err)
	}
	second, err := f.c.Resume(f.ctx, "second")
	if err != nil {
		t.Fatal(err)
	}
	old, body, err := f.store.Resolve(f.ctx, feedstore.Web, first.Root, path)
	if err != nil {
		t.Fatal(err)
	}
	got, current, err := f.store.Resolve(f.ctx, feedstore.Web, second.Root, path)
	if err != nil || old != got || !bytes.Equal(body, current) {
		t.Fatalf("pinned hashed filter URL lost: %v", err)
	}
}
