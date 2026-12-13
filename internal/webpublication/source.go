package webpublication

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/craftedsignal/threat-bot/internal/feedrenderer"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

var markdown = regexp.MustCompile(`^site/content/briefs/[^/]+\.md$`)
var release = regexp.MustCompile(`^site/static/stix/releases/(?:[0-9]{4}-(?:0[1-9]|1[0-2])-)?sha256-[0-9a-f]{64}\.json$`)
var month = regexp.MustCompile(`^site/static/stix/[0-9]{4}-(?:0[1-9]|1[0-2])\.json$`)

func publicPath(p string, e feedstore.Entry) (string, error) {
	valid := false
	switch e.Kind {
	case "public-input":
		valid = markdown.MatchString(p) && filepath.Base(p) != "_index.md" && e.MediaType == "text/markdown; charset=utf-8"
	case "public-stix":
		valid = (p == "site/static/stix.json" || release.MatchString(p) || month.MatchString(p)) && e.MediaType == "application/json"
	case "feed-metadata":
		valid = p == "site/static/stix/index.json" && e.MediaType == "application/json"
	}
	if p == "site/static/stix/index.json" && e.Ref.Size > feedstore.MaxMetadata {
		return "", fmt.Errorf("STIX index metadata bound")
	}
	if !valid || !validFile(feedrenderer.File{Path: p, SHA256: e.Ref.SHA256, Size: e.Ref.Size}, false) {
		return "", fmt.Errorf("unclassified public input %s", p)
	}
	return strings.TrimPrefix(p, "site/"), nil
}
func relevant(p string, e feedstore.Entry) bool {
	return e.Kind == "public-input" || e.Kind == "public-stix" || strings.HasPrefix(p, "site/")
}
func sortFiles(f []feedrenderer.File) {
	sort.Slice(f, func(i, j int) bool { return f[i].Path < f[j].Path })
}

// ancestry verifies exact roots and contiguous sequence down to a fixed accepted
// ancestor. It never follows event pointers or substitutes another Feed root.
func (c *Coordinator) ancestry(ctx context.Context, head feedstore.Head, ancestor feedstore.Source) error {
	if head.Schema != "feedstore-head-v1" || head.Namespace != feedstore.Feed || ancestor.Sequence == 0 || head.Sequence < ancestor.Sequence {
		return fmt.Errorf("invalid Feed lineage bounds")
	}
	ref, seq := head.Root, head.Sequence
	for n := 0; n < maxAncestry; n++ {
		root, e := c.Store.ReadRoot(ctx, feedstore.Feed, ref)
		if e != nil || root.Sequence != seq {
			return fmt.Errorf("invalid Feed lineage root: %v", e)
		}
		if seq == ancestor.Sequence {
			if ref != ancestor.Root {
				return fmt.Errorf("alien Feed ancestor")
			}
			return nil
		}
		if root.Previous == nil {
			return fmt.Errorf("missing Feed ancestor")
		}
		ref = *root.Previous
		seq--
	}
	return fmt.Errorf("feed ancestry cap exceeded")
}
func (c *Coordinator) sourceInventory(ctx context.Context, source feedstore.Source) ([]SourceFile, error) {
	result := []SourceFile{}
	e := c.Store.WalkShards(ctx, feedstore.Feed, source.Root, func(_ string, entries map[string]feedstore.Entry) error {
		for p, entry := range entries {
			if !relevant(p, entry) {
				continue
			}
			if _, e := publicPath(p, entry); e != nil {
				return e
			}
			if len(result) >= maxEntries {
				return fmt.Errorf("public inventory cap")
			}
			result = append(result, SourceFile{Path: p, Entry: entry})
		}
		return nil
	})
	if e != nil {
		return nil, e
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result, nil
}

// FreezeSource selects only actual currentHead under a fixed reviewed Policy.
// Events are hints; they cannot select or retarget publication authority.
func (c *Coordinator) FreezeSource(ctx context.Context, p Policy) (Trust, error) {
	var trust Trust
	if c.Store == nil || p.Revision == "" || len(p.Tools) == 0 {
		return trust, fmt.Errorf("missing fixed publication policy")
	}
	head, _, e := c.Store.ReadHead(ctx, feedstore.Feed)
	if e != nil {
		return trust, e
	}
	if e = c.ancestry(ctx, head, feedstore.Source{Sequence: p.FeedAnchor.Sequence, Root: p.FeedAnchor.Root}); e != nil {
		return trust, e
	}
	if p.FeedAnchor.Schema != "feedstore-head-v1" || p.FeedAnchor.Namespace != feedstore.Feed {
		return trust, fmt.Errorf("invalid accepted Feed anchor")
	}
	source := feedstore.Source{Sequence: head.Sequence, Root: head.Root}
	inventory, e := c.sourceInventory(ctx, source)
	if e != nil {
		return trust, e
	}
	trust = Trust{FeedAnchor: p.FeedAnchor, Source: source, PublicInputs: inventory, PublicInventorySHA256: hashJSON(inventory), Revision: p.Revision, ProjectInputs: p.ProjectInputs, Tools: p.Tools, Baseline: p.Baseline, Legacy: p.Legacy}
	// Detach all slices/pointers from mutable caller configuration.
	b, e := json.Marshal(trust)
	if e != nil {
		return Trust{}, e
	}
	e = json.Unmarshal(b, &trust)
	return trust, e
}
func (c *Coordinator) verifySource(ctx context.Context, t Trust) (feedstore.Head, error) {
	h, _, e := c.Store.ReadHead(ctx, feedstore.Feed)
	if e != nil {
		return h, e
	}
	if t.FeedAnchor.Schema != "feedstore-head-v1" || t.FeedAnchor.Namespace != feedstore.Feed {
		return h, fmt.Errorf("invalid accepted Feed anchor")
	}
	if e = c.ancestry(ctx, h, t.Source); e != nil {
		return h, e
	}
	selected := feedstore.Head{Schema: "feedstore-head-v1", Namespace: feedstore.Feed, Sequence: t.Source.Sequence, Root: t.Source.Root}
	if e = c.ancestry(ctx, selected, feedstore.Source{Sequence: t.FeedAnchor.Sequence, Root: t.FeedAnchor.Root}); e != nil {
		return h, e
	}
	inventory, e := c.sourceInventory(ctx, t.Source)
	if e != nil {
		return h, e
	}
	if t.PublicInventorySHA256 != hashJSON(t.PublicInputs) || !same(inventory, t.PublicInputs) {
		return h, fmt.Errorf("incomplete or changed canonical public inventory")
	}
	return h, nil
}

// Materialize writes all accepted public Markdown, STIX index, current and
// historical bundle/alias bytes from one pinned root into a newly owned private
// project directory. Caller supplies reviewed skeleton/dependencies separately;
// Prepare verifies their complete inventory through the actual renderer report.
func (c *Coordinator) Materialize(ctx context.Context, t Trust, destination string) error {
	if _, e := c.verifySource(ctx, t); e != nil {
		return e
	}
	if e := os.Mkdir(destination, 0700); e != nil {
		return e
	}
	complete := false
	defer func() {
		if !complete {
			_ = os.RemoveAll(destination)
		}
	}()
	for _, s := range t.PublicInputs {
		if e := ctx.Err(); e != nil {
			return e
		}
		p, e := publicPath(s.Path, s.Entry)
		if e != nil {
			return e
		}
		got, b, e := c.Store.Resolve(ctx, feedstore.Feed, t.Source.Root, s.Path)
		if e != nil {
			return e
		}
		if got != s.Entry {
			return fmt.Errorf("public entry changed")
		}
		if e = materializedJSON(s, b); e != nil {
			return e
		}
		name := filepath.Join(destination, filepath.FromSlash(p))
		if e = os.MkdirAll(filepath.Dir(name), 0700); e != nil {
			return e
		}
		if e = os.WriteFile(name, b, 0600); e != nil {
			return e
		}
	}
	complete = true
	return nil
}

func materializedJSON(s SourceFile, b []byte) error {
	if s.Entry.Kind != "public-stix" && s.Path != "site/static/stix/index.json" {
		return nil
	}
	var object map[string]json.RawMessage
	if e := json.Unmarshal(b, &object); e != nil {
		return fmt.Errorf("invalid materialized public JSON")
	}
	var kind string
	_ = json.Unmarshal(object["type"], &kind)
	if kind == "craftedsignal.feed-object" || s.Entry.Kind == "public-stix" && kind != "bundle" {
		return fmt.Errorf("unmaterialized STIX bytes")
	}
	return nil
}

func (c *Coordinator) verifyPublicBodies(ctx context.Context, t Trust) error {
	for _, s := range t.PublicInputs {
		got, b, e := c.Store.Resolve(ctx, feedstore.Feed, t.Source.Root, s.Path)
		if e != nil || got != s.Entry {
			return fmt.Errorf("pinned public source bytes unavailable: %v", e)
		}
		if e = materializedJSON(s, b); e != nil {
			return e
		}
	}
	return nil
}
