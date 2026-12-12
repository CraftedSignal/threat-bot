package webpublication

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/feedrenderer"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

type PreviousWeb struct {
	Head       feedstore.Head
	Generation int64
	RecipeRef  feedstore.Ref
	Recipe     Recipe
}

func (c *Coordinator) LoadPrevious(ctx context.Context, h feedstore.Head, generation int64) (PreviousWeb, error) {
	var previous PreviousWeb
	if h.Schema != "feedstore-head-v1" || h.Namespace != feedstore.Web || generation <= 0 {
		return previous, fmt.Errorf("invalid prior head")
	}
	root, e := c.Store.ReadRoot(ctx, feedstore.Web, h.Root)
	if e != nil {
		return previous, e
	}
	if root.Sequence != h.Sequence {
		return previous, fmt.Errorf("prior head sequence mismatch")
	}
	ref, r, e := c.readRecipe(ctx, root.Operation.PayloadSHA256)
	if e != nil {
		return previous, fmt.Errorf("prior recipe unavailable: %w", e)
	}
	if root.Operation.ID != r.ID || root.Source == nil || *root.Source != r.Trust.Source || (root.Previous == nil) != (r.Base == nil) || r.Base != nil && (*root.Previous != r.Base.Root || root.Sequence != r.Base.Sequence+1) || r.Base == nil && root.Sequence != 1 {
		return previous, fmt.Errorf("prior root/recipe binding mismatch")
	}
	tree, e := c.Store.Walk(ctx, feedstore.Web, h.Root, maxEntries)
	if e != nil {
		return previous, e
	}
	if len(tree) != len(r.Desired) {
		return previous, fmt.Errorf("prior complete output map mismatch")
	}
	for _, d := range r.Desired {
		if got, ok := tree[d.Path]; !ok || got != d.Entry {
			return previous, fmt.Errorf("prior output mismatch at %s", d.Path)
		}
	}
	if _, e = c.verifySource(ctx, r.Trust); e != nil {
		return previous, e
	}
	if e = c.verifyPublicBodies(ctx, r.Trust); e != nil {
		return previous, e
	}
	return PreviousWeb{Head: h, Generation: generation, RecipeRef: ref, Recipe: r}, nil
}

type captured struct {
	observed      feedstore.Head
	base          *feedstore.Head
	generation    int64
	previous      *PreviousWeb
	previousState feedrenderer.RouteState
}

func (c *Coordinator) capture(ctx context.Context, t Trust) (captured, error) {
	result := captured{previousState: feedrenderer.RouteState{Mappings: []feedrenderer.RouteMapping{}, Owners: []feedrenderer.RouteOwner{}, LegacyMappings: []feedrenderer.RouteMapping{}}}
	h, e := c.verifySource(ctx, t)
	if e != nil {
		return result, e
	}
	result.observed = h
	base, g, e := c.Store.ReadHead(ctx, feedstore.Web)
	if errors.Is(e, feedstore.ErrNotFound) {
		return result, nil
	}
	if e != nil {
		return result, e
	}
	previous, e := c.LoadPrevious(ctx, base, g)
	if e != nil {
		return result, e
	}
	if previous.Recipe.Trust.FeedAnchor != t.FeedAnchor || previous.Recipe.Trust.Source.Sequence > t.Source.Sequence {
		return result, fmt.Errorf("prior source lineage mismatch")
	}
	result.base = &base
	result.generation = g
	result.previous = &previous
	result.previousState = previous.Recipe.Report.RouteState
	return result, nil
}

type PrepareInputs struct {
	ID      string
	Options feedrenderer.Options
	Log     io.Writer
}

// Prepare always derives canonical source authority and invokes the real checked
// renderer. It never accepts a caller's fabricated report. A preparing crash is
// deliberately held; only a sealed recipe can be resumed without rerendering.
func (c *Coordinator) Prepare(ctx context.Context, in PrepareInputs) (feedstore.Ref, error) {
	if c.Store == nil || c.Journal == nil {
		return feedstore.Ref{}, fmt.Errorf("missing durable publication adapter")
	}
	unlock, e := c.Journal.LockPublication()
	if e != nil {
		return feedstore.Ref{}, e
	}
	defer unlock()
	if _, e := c.Store.ReadWebOperation(ctx, in.ID); e == nil {
		return feedstore.Ref{}, fmt.Errorf("operation already sealed; resume exact recipe")
	} else if !errors.Is(e, feedstore.ErrNotFound) {
		return feedstore.Ref{}, e
	}
	t, e := c.FreezeSource(ctx, c.Policy)
	if e != nil {
		return feedstore.Ref{}, e
	}
	cap, e := c.capture(ctx, t)
	if e != nil {
		return feedstore.Ref{}, e
	}
	if prior, e := c.Journal.UnresolvedPublicationAttempt("web"); e != nil {
		return feedstore.Ref{}, e
	} else if prior != nil {
		return feedstore.Ref{}, storage.ErrPublicationBusy
	}
	a, e := c.Journal.BeginWebPublicationAttempt(in.ID, hashJSON(t))
	if e != nil {
		return feedstore.Ref{}, e
	}
	o := in.Options
	o.Clock = a.RenderTime.Format(time.RFC3339Nano)
	o.Revision = t.Revision
	o.PreviousRouteState = cap.previousState
	report, e := feedrenderer.Build(ctx, o, in.Log)
	if e != nil {
		// This invocation knows Build returned before any operation binding or CAS.
		return feedstore.Ref{}, errors.Join(e, c.Journal.AbortPublicationAttempt(a.ID))
	}
	return c.prepareReport(ctx, a, t, cap, report, o.Destination)
}

func (c *Coordinator) prepareReport(ctx context.Context, a *storage.PublicationAttempt, t Trust, cap captured, report feedrenderer.Report, destination string) (result feedstore.Ref, resultErr error) {
	if a == nil || a.Namespace != "web" || a.State != "preparing" || len(a.Rows) != 0 || a.Fingerprint != hashJSON(t) || a.RenderTime.Format(time.RFC3339Nano) != report.Clock || !same(report.PreviousState, cap.previousState) {
		return feedstore.Ref{}, fmt.Errorf("frozen attempt/report mismatch")
	}
	bindingAttempted := false
	defer func() {
		if resultErr != nil && !bindingAttempted {
			resultErr = errors.Join(resultErr, c.Journal.AbortPublicationAttempt(a.ID))
		}
	}()
	r := Recipe{Schema: "web-publication-v1", ID: a.ID, Fingerprint: a.Fingerprint, Trust: t, ObservedFeedHead: cap.observed, Base: cap.base, BaseGeneration: cap.generation, Report: report, Desired: []DesiredFile{}, Deleted: []string{}}
	if cap.previous != nil {
		ref := cap.previous.RecipeRef
		r.PreviousRecipe = &ref
	}
	// Validate all report/trust/state fields before any upload, using the same
	// desired-entry construction as will be sealed (never local candidate hashes).
	desired := map[string]DesiredFile{}
	for _, f := range report.Files {
		desired[f.Path] = DesiredFile{Path: f.Path, Entry: entry(f)}
	}
	for _, d := range desired {
		r.Desired = append(r.Desired, d)
	}
	sort.Slice(r.Desired, func(i, j int) bool { return r.Desired[i].Path < r.Desired[j].Path })
	if e := validateRecipe(r); e != nil {
		return feedstore.Ref{}, e
	}
	if _, e := c.verifySource(ctx, t); e != nil {
		return feedstore.Ref{}, e
	}
	for _, s := range t.PublicInputs {
		got, b, e := c.Store.Resolve(ctx, feedstore.Feed, t.Source.Root, s.Path)
		if e != nil || got != s.Entry {
			return feedstore.Ref{}, fmt.Errorf("source bytes unavailable: %v", e)
		}
		if e = materializedJSON(s, b); e != nil {
			return feedstore.Ref{}, e
		}
	}
	if e := checkOutputTree(destination, report.Files); e != nil {
		return feedstore.Ref{}, e
	}
	for _, f := range report.Files {
		b, e := readOutput(filepath.Join(destination, filepath.FromSlash(f.Path)), f.Size)
		if e != nil {
			return feedstore.Ref{}, e
		}
		if int64(len(b)) != f.Size || hashBytes(b) != f.SHA256 {
			return feedstore.Ref{}, fmt.Errorf("fresh output byte mismatch: %s", f.Path)
		}
		actual, e := fileMIME(f.Path, b)
		if e != nil || actual != f.MediaType {
			return feedstore.Ref{}, fmt.Errorf("fresh output MIME mismatch: %s", f.Path)
		}
		staged, e := c.Store.Stage(ctx, feedstore.Web, "rendered-asset", f.MediaType, strings.NewReader(string(b)))
		if e != nil {
			return feedstore.Ref{}, e
		}
		if staged != entry(f) {
			return feedstore.Ref{}, fmt.Errorf("staged output mismatch")
		}
	}
	if cap.previous != nil {
		for _, old := range cap.previous.Recipe.Desired {
			if !retainedAsset(old.Path, old.Entry.MediaType) {
				continue
			}
			got, _, e := c.Store.Resolve(ctx, feedstore.Web, cap.previous.Head.Root, old.Path)
			if e != nil || got != old.Entry {
				return feedstore.Ref{}, fmt.Errorf("retained bytes unavailable: %s: %v", old.Path, e)
			}
			if current, ok := desired[old.Path]; ok {
				if current.Entry != old.Entry {
					return feedstore.Ref{}, fmt.Errorf("hashed URL byte conflict: %s", old.Path)
				}
			} else {
				old.Retained = true
				desired[old.Path] = old
			}
		}
		for _, old := range cap.previous.Recipe.Desired {
			if _, ok := desired[old.Path]; !ok {
				r.Deleted = append(r.Deleted, old.Path)
			}
		}
	}
	r.Desired = r.Desired[:0]
	for _, d := range desired {
		r.Desired = append(r.Desired, d)
	}
	sort.Slice(r.Desired, func(i, j int) bool { return r.Desired[i].Path < r.Desired[j].Path })
	sort.Strings(r.Deleted)
	if e := validateRecipe(r); e != nil {
		return feedstore.Ref{}, e
	}
	raw, e := marshalRecipe(r)
	if e != nil {
		return feedstore.Ref{}, e
	}
	ref, e := c.Store.WriteWebControl(ctx, raw)
	if e != nil {
		return feedstore.Ref{}, e
	}
	bindingAttempted = true
	if e = c.Store.SealWebOperation(ctx, a.ID, ref, hashJSON(policyFor(t))); e != nil {
		return feedstore.Ref{}, e
	}
	plan, e := marshalRecipeRef(ref)
	if e != nil {
		return feedstore.Ref{}, e
	}
	if e = c.Journal.SealPublicationAttempt(a.ID, plan, ref.SHA256); e != nil {
		return feedstore.Ref{}, e
	}
	return ref, nil
}
func checkOutputTree(root string, files []feedrenderer.File) error {
	info, e := os.Lstat(root)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("unsafe output root")
	}
	expected := map[string]bool{}
	for _, f := range files {
		expected[f.Path] = true
	}
	e = filepath.WalkDir(root, func(name string, item fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name == root {
			return nil
		}
		if item.IsDir() {
			return nil
		}
		p, e := filepath.Rel(root, name)
		if e != nil {
			return e
		}
		p = filepath.ToSlash(p)
		if item.Type()&os.ModeSymlink != 0 || !item.Type().IsRegular() || !expected[p] {
			return fmt.Errorf("unreported or unsafe output %s", p)
		}
		delete(expected, p)
		return nil
	})
	if e != nil {
		return e
	}
	if len(expected) > 0 {
		return fmt.Errorf("missing fresh output")
	}
	return nil
}
func fileMIME(p string, b []byte) (string, error) {
	types := map[string]string{".html": "text/html; charset=utf-8", ".json": "application/json", ".xml": "application/xml", ".txt": "text/plain; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".woff2": "font/woff2", ".wasm": "application/wasm", ".pf_index": "application/octet-stream", ".pf_meta": "application/octet-stream", ".pf_fragment": "application/octet-stream"}
	result := types[strings.ToLower(filepath.Ext(p))]
	if result == "" {
		result = http.DetectContentType(b)
	}
	if _, _, e := mime.ParseMediaType(result); e != nil {
		return "", e
	}
	return result, nil
}

func readOutput(name string, size int64) ([]byte, error) {
	f, e := os.Open(name)
	if e != nil {
		return nil, e
	}
	b, readErr := io.ReadAll(io.LimitReader(f, size+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return b, nil
}
