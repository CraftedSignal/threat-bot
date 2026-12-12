// Package webpublication implements source-only exact Web publication. It is not
// runtime wiring: operator lineage/site/tool/bootstrap acceptance is required,
// and existing credentials may lack the private-control prefix. Permission or
// provenance failure holds publication without any public-path fallback.
package webpublication

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/craftedsignal/threat-bot/internal/feedrenderer"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedrelease"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

const maxEntries = 1000000
const maxAncestry = 10000

// Policy contains fixed operator-reviewed trust, never event-supplied roots.
// ProjectInputs covers reviewed site/dependency files excluding public Feed
// materialization. Tools binds the exact renderer executables.
type Policy struct {
	FeedAnchor    feedstore.Head                `json:"feed_anchor"`
	Revision      string                        `json:"revision"`
	ProjectInputs []feedrenderer.File           `json:"project_inputs"`
	Tools         []feedrenderer.File           `json:"tools"`
	Baseline      *feedrenderer.BaselineBinding `json:"baseline,omitempty"`
	Legacy        *feedrenderer.LegacyBinding   `json:"legacy,omitempty"`
}

type SourceFile struct {
	Path  string          `json:"path"`
	Entry feedstore.Entry `json:"entry"`
}

// Trust freezes independently verified canonical Feed metadata before local
// materialization. Steady-state inventories come from FreezeSource, not humans.
type Trust struct {
	FeedAnchor            feedstore.Head                `json:"feed_anchor"`
	Source                feedstore.Source              `json:"source"`
	PublicInputs          []SourceFile                  `json:"public_inputs"`
	PublicInventorySHA256 string                        `json:"public_inventory_sha256"`
	Revision              string                        `json:"revision"`
	Tools                 []feedrenderer.File           `json:"tools"`
	ProjectInputs         []feedrenderer.File           `json:"project_inputs"`
	Baseline              *feedrenderer.BaselineBinding `json:"baseline,omitempty"`
	Legacy                *feedrenderer.LegacyBinding   `json:"legacy,omitempty"`
}

type DesiredFile struct {
	Path     string          `json:"path"`
	Entry    feedstore.Entry `json:"entry"`
	Retained bool            `json:"retained,omitempty"`
}

type Recipe struct {
	Schema           string              `json:"schema"`
	ID               string              `json:"id"`
	Fingerprint      string              `json:"fingerprint"`
	Trust            Trust               `json:"trust"`
	ObservedFeedHead feedstore.Head      `json:"observed_feed_head"`
	Base             *feedstore.Head     `json:"base"`
	BaseGeneration   int64               `json:"base_generation"`
	PreviousRecipe   *feedstore.Ref      `json:"previous_recipe"`
	Report           feedrenderer.Report `json:"report"`
	Desired          []DesiredFile       `json:"desired"`
	Deleted          []string            `json:"deleted"`
}

// Journal exposes existing durable transitions. DB satisfies it; implementations
// must preserve their atomic/write-once semantics (including receipt persistence).
type Journal interface {
	LockPublication() (func(), error)
	BeginWebPublicationAttempt(string, string) (*storage.PublicationAttempt, error)
	LoadPublicationAttempt(string, string) (*storage.PublicationAttempt, error)
	UnresolvedPublicationAttempt(string) (*storage.PublicationAttempt, error)
	RestoreWebPublicationAttempt(string, string, time.Time, []byte, string) (*storage.PublicationAttempt, error)
	SealPublicationAttempt(string, []byte, string) error
	MarkPublicationUnknown(string) error
	ConfirmPublicationAttempt(string, []byte) error
	CompletePublicationAttempt(string) error
	AbortPublicationAttempt(string) error
}

type Coordinator struct {
	Store   *feedstore.Store
	Journal Journal
	Policy  Policy
}

func hashBytes(raw []byte) string                      { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
func marshalRecipe(r Recipe) ([]byte, error)           { return json.Marshal(r) }
func marshalRecipeRef(r feedstore.Ref) ([]byte, error) { return json.Marshal(r) }
func hashJSON(v any) string                            { b, _ := json.Marshal(v); return hashBytes(b) }
func same(a, b any) bool {
	aa, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return bytes.Equal(aa, bb)
}
func entry(f feedrenderer.File) feedstore.Entry {
	return feedstore.Entry{Ref: feedstore.Ref{SHA256: f.SHA256, Size: f.Size}, Kind: "rendered-asset", MediaType: f.MediaType}
}
func strict(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	if e := d.Decode(new(any)); e != io.EOF {
		return fmt.Errorf("trailing JSON")
	}
	b, e := json.Marshal(v)
	if e != nil || !bytes.Equal(b, raw) {
		return fmt.Errorf("noncanonical, duplicate or incomplete JSON")
	}
	return nil
}
func validFile(f feedrenderer.File, output bool) bool {
	return feedrelease.ValidPath(f.Path) && feedrelease.ValidHash(f.SHA256) && f.Size >= 0 && f.Size <= feedstore.MaxArtifact && (!output || f.LinkTarget == "" && f.MediaType != "")
}
func validateFiles(files []feedrenderer.File, output bool) error {
	if len(files) > maxEntries {
		return fmt.Errorf("file inventory cap")
	}
	seen := map[string]bool{}
	for _, f := range files {
		if seen[f.Path] || !validFile(f, output) {
			return fmt.Errorf("invalid file inventory %q", f.Path)
		}
		seen[f.Path] = true
	}
	return nil
}
func state(s feedrenderer.RouteState) error {
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	_, e = feedrenderer.ReadRouteState(bytes.NewReader(b))
	return e
}
func validateRecipe(r Recipe) error {
	if r.Schema != "web-publication-v1" || r.ID == "" || len(r.ID) > 256 || r.Fingerprint != hashJSON(r.Trust) || r.Report.Schema != "feed-renderer-offline-v1" || r.Report.Revision != r.Trust.Revision || r.Trust.Revision == "" {
		return fmt.Errorf("invalid recipe identity")
	}
	clock, e := time.Parse(time.RFC3339Nano, r.Report.Clock)
	if e != nil || clock.Format(time.RFC3339Nano) != r.Report.Clock {
		return fmt.Errorf("invalid frozen clock")
	}
	if r.Base == nil {
		if r.BaseGeneration != 0 || r.PreviousRecipe != nil || !emptyState(r.Report.PreviousState) {
			return fmt.Errorf("invalid initial Web state")
		}
	} else if r.BaseGeneration <= 0 || r.PreviousRecipe == nil || r.Base.Schema != "feedstore-head-v1" || r.Base.Namespace != feedstore.Web || r.Base.Sequence == 0 {
		return fmt.Errorf("invalid previous Web binding")
	}
	if r.Trust.PublicInventorySHA256 != hashJSON(r.Trust.PublicInputs) || len(r.Trust.PublicInputs) > maxEntries {
		return fmt.Errorf("invalid source inventory")
	}
	if e = validateFiles(r.Report.Inputs, false); e != nil {
		return e
	}
	if r.Report.InputSHA256 != hashJSON(r.Report.Inputs) {
		return fmt.Errorf("input digest mismatch")
	}
	if e = validateCompleteReport(r.Report); e != nil {
		return e
	}
	seenTools := map[string]bool{}
	for _, tool := range r.Report.Tools {
		if !feedrelease.ValidPath(tool.Path) || !feedrelease.ValidHash(tool.SHA256) || tool.Size < 0 || tool.LinkTarget != "" || seenTools[tool.Path] {
			return fmt.Errorf("invalid tool inventory")
		}
		seenTools[tool.Path] = true
	}
	if len(r.Trust.Tools) == 0 || !same(r.Report.Tools, r.Trust.Tools) {
		return fmt.Errorf("unaccepted tools")
	}
	if !same(r.Report.Baseline, r.Trust.Baseline) || !same(r.Report.LegacySource, r.Trust.Legacy) {
		return fmt.Errorf("unaccepted baseline or legacy binding")
	}
	if e = state(r.Report.PreviousState); e != nil {
		return e
	}
	if e = state(r.Report.RouteState); e != nil {
		return e
	}
	if e = preservesState(r.Report.PreviousState, r.Report.RouteState); e != nil {
		return e
	}
	expected := append([]feedrenderer.File{}, r.Trust.ProjectInputs...)
	previous := ""
	for _, s := range r.Trust.PublicInputs {
		if s.Path <= previous {
			return fmt.Errorf("duplicate or unsorted public input")
		}
		previous = s.Path
		project, e := publicPath(s.Path, s.Entry)
		if e != nil {
			return e
		}
		expected = append(expected, feedrenderer.File{Path: project, SHA256: s.Entry.Ref.SHA256, Size: s.Entry.Ref.Size})
	}
	sortFiles(expected)
	if e = validateFiles(expected, false); e != nil {
		return e
	}
	actualInputs := append([]feedrenderer.File{}, r.Report.Inputs...)
	sort.Slice(actualInputs, func(i, j int) bool { return actualInputs[i].Path < actualInputs[j].Path })
	if !same(expected, actualInputs) {
		return fmt.Errorf("report input does not match accepted project and Feed inventory")
	}
	if e = validateFiles(r.Report.Files, true); e != nil {
		return e
	}
	if len(r.Report.Files) == 0 || len(r.Desired) > maxEntries {
		return fmt.Errorf("empty or excessive desired set")
	}
	fresh := map[string]feedstore.Entry{}
	var total int64
	for _, f := range r.Report.Files {
		fresh[f.Path] = entry(f)
		total += f.Size
	}
	if total != r.Report.OutputBytes {
		return fmt.Errorf("output byte total mismatch")
	}
	previous = ""
	for _, d := range r.Desired {
		if d.Path <= previous || !feedrelease.ValidPath(d.Path) || !feedrelease.ValidHash(d.Entry.Ref.SHA256) || d.Entry.Ref.Size < 0 || d.Entry.Ref.Size > feedstore.MaxArtifact || d.Entry.Kind != "rendered-asset" {
			return fmt.Errorf("invalid desired entry")
		}
		previous = d.Path
		if want, ok := fresh[d.Path]; ok {
			if d.Retained || d.Entry != want {
				return fmt.Errorf("fresh desired entry mismatch")
			}
			delete(fresh, d.Path)
		} else if !d.Retained || !retainedAsset(d.Path, d.Entry.MediaType) {
			return fmt.Errorf("unadmitted retained asset")
		}
	}
	if len(fresh) != 0 {
		return fmt.Errorf("missing fresh output")
	}
	previous = ""
	desired := map[string]bool{}
	for _, d := range r.Desired {
		desired[d.Path] = true
	}
	for _, p := range r.Deleted {
		if p <= previous || !feedrelease.ValidPath(p) || desired[p] {
			return fmt.Errorf("invalid deletion")
		}
		previous = p
	}
	return nil
}
func emptyState(s feedrenderer.RouteState) bool {
	return len(s.Mappings) == 0 && len(s.Owners) == 0 && len(s.LegacyMappings) == 0
}
func preservesState(old, new feedrenderer.RouteState) error {
	mappings := map[string]string{}
	for _, m := range new.Mappings {
		mappings[m.Path] = m.URL
	}
	for _, m := range old.Mappings {
		if mappings[m.Path] != m.URL {
			return fmt.Errorf("lost routing tombstone")
		}
	}
	owners := map[string]string{}
	for _, m := range new.Owners {
		owners[m.BasePath] = m.Path
	}
	for _, m := range old.Owners {
		if owners[m.BasePath] != m.Path {
			return fmt.Errorf("lost routing owner")
		}
	}
	legacy := map[string]string{}
	for _, m := range new.LegacyMappings {
		legacy[m.Path] = m.URL
	}
	for _, m := range old.LegacyMappings {
		if legacy[m.Path] != m.URL {
			return fmt.Errorf("lost legacy routing owner")
		}
	}
	return nil
}
func (c *Coordinator) readRecipe(ctx context.Context, digest string) (feedstore.Ref, Recipe, error) {
	ref, b, e := c.Store.ReadWebControl(ctx, digest)
	if e != nil {
		return ref, Recipe{}, e
	}
	var r Recipe
	if e = strict(b, &r); e == nil {
		e = validateRecipe(r)
	}
	return ref, r, e
}

func policyFor(t Trust) Policy {
	return Policy{FeedAnchor: t.FeedAnchor, Revision: t.Revision, ProjectInputs: t.ProjectInputs, Tools: t.Tools, Baseline: t.Baseline, Legacy: t.Legacy}
}
