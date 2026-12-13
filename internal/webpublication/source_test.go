package webpublication

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

func TestMaterializePreservesActualSTIXCurrentHistoricalAndAliases(t *testing.T) {
	f := newFixture(t)
	current := `{"type":"bundle","id":"bundle--current","objects":[]}`
	historical := `{"type":"bundle","id":"bundle--history","objects":[]}`
	currentPath := "site/static/stix/releases/sha256-" + hashBytes([]byte(current)) + ".json"
	historyPath := "site/static/stix/releases/2025-01-sha256-" + hashBytes([]byte(historical)) + ".json"
	index := fmt.Sprintf(`{"version":"2.0","spec_version":"2.1","rolling":{"path":"/stix/releases/sha256-%s.json","checksum":"sha256:%s","size_bytes":%d,"report_count":0},"months":[]}`, hashBytes([]byte(current)), hashBytes([]byte(current)), len(current))
	changes := []feedstore.Change{}
	for p, b := range map[string]string{currentPath: current, historyPath: historical, "site/static/stix.json": current, "site/static/stix/2025-01.json": historical, "site/static/stix/index.json": index} {
		kind := "public-stix"
		if strings.HasSuffix(p, "index.json") {
			kind = "feed-metadata"
		}
		changes = append(changes, feedstore.Change{Path: p, Data: []byte(b), Kind: kind, MediaType: "application/json"})
	}
	h, g, _ := f.store.ReadHead(f.ctx, feedstore.Feed)
	if _, e := f.store.Commit(f.ctx, feedstore.Feed, &h, g, feedstore.Operation{ID: "with-stix", PayloadSHA256: strings.Repeat("d", 64)}, nil, changes); e != nil {
		t.Fatal(e)
	}
	frozen, e := f.c.FreezeSource(f.ctx, f.c.Policy)
	if e != nil {
		t.Fatal(e)
	}
	if len(frozen.PublicInputs) != 6 {
		t.Fatalf("omitted public input %+v", frozen.PublicInputs)
	}
	dir := filepath.Join(t.TempDir(), "project")
	if e = f.c.Materialize(f.ctx, frozen, dir); e != nil {
		t.Fatal(e)
	}
	for _, change := range changes {
		b, e := os.ReadFile(filepath.Join(dir, strings.TrimPrefix(change.Path, "site/")))
		if e != nil || string(b) != string(change.Data) {
			t.Fatalf("STIX bytes rewritten or omitted %s: %v", change.Path, e)
		}
	}
}

func TestUnclassifiedCanonicalInputAndPointerBytesHold(t *testing.T) {
	for _, mode := range []string{"unknown-public-path", "unknown-site-kind", "pointer", "missing-source-bytes"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			change := feedstore.Change{Path: "site/static/stix.json", Data: []byte(`{"type":"craftedsignal.feed-object","url":"https://untrusted.invalid/pointer"}`), Kind: "public-stix", MediaType: "application/json"}
			if mode == "unknown-public-path" {
				change = feedstore.Change{Path: "site/unclassified/input.md", Data: []byte("public"), Kind: "public-input", MediaType: "text/markdown; charset=utf-8"}
			}
			if mode == "unknown-site-kind" {
				change.Kind = "encrypted-envelope"
			}
			if mode != "missing-source-bytes" {
				h, g, _ := f.store.ReadHead(f.ctx, feedstore.Feed)
				if _, e := f.store.Commit(f.ctx, feedstore.Feed, &h, g, feedstore.Operation{ID: "bad", PayloadSHA256: strings.Repeat("e", 64)}, nil, []feedstore.Change{change}); e != nil {
					t.Fatal(e)
				}
			} else {
				f.backend.mu.Lock()
				for name := range f.backend.objects {
					if strings.HasPrefix(name, "public-catalog/feed/objects/") {
						delete(f.backend.objects, name)
					}
				}
				f.backend.mu.Unlock()
			}
			frozen, e := f.c.FreezeSource(f.ctx, f.c.Policy)
			if strings.HasPrefix(mode, "unknown") {
				if e == nil {
					t.Fatal("unclassified canonical entry accepted")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			destination := filepath.Join(t.TempDir(), "held")
			if e = f.c.Materialize(f.ctx, frozen, destination); e == nil {
				t.Fatal("pointer/missing source bytes accepted")
			}
			if _, e = os.Stat(destination); !os.IsNotExist(e) {
				t.Fatal("partial materialization left as usable project")
			}
		})
	}
}

func TestRootOperationRequiresExactPrivateReportOutputMap(t *testing.T) {
	f := newFixture(t)
	ref, e := f.prepared("one", map[string]string{"index.html": "first"})
	if e != nil {
		t.Fatal(e)
	}
	r := f.load(ref)
	// A syntactically valid forged route state/report still cannot substitute for
	// the full root output map. Use the original valid report with an extra path.
	r.ID = "forged"
	b, _ := json.Marshal(r)
	forged, e := f.store.WriteWebControl(f.ctx, b)
	if e != nil {
		t.Fatal(e)
	}
	out, e := f.store.Commit(f.ctx, feedstore.Web, nil, 0, feedstore.Operation{ID: r.ID, PayloadSHA256: forged.SHA256}, &f.trust.Source, []feedstore.Change{{Path: "index.html", Data: []byte("first"), Kind: "rendered-asset", MediaType: "text/html; charset=utf-8"}, {Path: "surprise.html", Data: []byte("foreign"), Kind: "rendered-asset", MediaType: "text/html; charset=utf-8"}})
	if e != nil {
		t.Fatal(e)
	}
	h, g, _ := f.store.ReadHead(f.ctx, feedstore.Web)
	if h.Root != out.Root {
		t.Fatal("fixture root")
	}
	if _, e = f.c.LoadPrevious(f.ctx, h, g); e == nil {
		t.Fatal("incomplete private desired set accepted")
	}
}

func TestSTIXIndexMetadataBoundHoldsBeforeMaterialization(t *testing.T) {
	f := newFixture(t)
	h, g, _ := f.store.ReadHead(f.ctx, feedstore.Feed)
	body := []byte(`{"padding":"` + strings.Repeat("x", feedstore.MaxMetadata) + `"}`)
	if _, e := f.store.Commit(f.ctx, feedstore.Feed, &h, g, feedstore.Operation{ID: "oversized-index", PayloadSHA256: strings.Repeat("d", 64)}, nil, []feedstore.Change{{Path: "site/static/stix/index.json", Kind: "feed-metadata", MediaType: "application/json", Data: body}}); e != nil {
		t.Fatal(e)
	}
	if _, e := f.c.FreezeSource(f.ctx, f.c.Policy); e == nil {
		t.Fatal("STIX metadata exceeded existing 1MiB bound")
	}
}

func TestAlienActualCurrentHeadCannotRetargetAcceptedAnchor(t *testing.T) {
	f := newFixture(t)
	root, e := f.store.ReadRoot(f.ctx, feedstore.Feed, f.trust.Source.Root)
	if e != nil {
		t.Fatal(e)
	}
	root.Operation.ID = "alien-genesis"
	raw, _ := json.Marshal(root)
	ref := feedstore.Ref{SHA256: hashBytes(raw), Size: int64(len(raw))}
	h := feedstore.Head{Schema: "feedstore-head-v1", Namespace: feedstore.Feed, Sequence: 1, Root: ref}
	headRaw, _ := json.Marshal(h)
	f.backend.mu.Lock()
	f.backend.next++
	f.backend.objects["public-catalog/feed/snapshots/sha256/"+ref.SHA256+".json"] = memoryObject{raw, f.backend.next}
	f.backend.next++
	f.backend.objects["public-catalog/feed/head/current.json"] = memoryObject{headRaw, f.backend.next}
	f.backend.mu.Unlock()
	if _, e = f.c.FreezeSource(f.ctx, f.c.Policy); e == nil {
		t.Fatal("actual currentHead alien lineage was accepted")
	}
}
