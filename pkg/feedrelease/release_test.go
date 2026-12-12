package feedrelease

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

type fixture struct {
	bodies   map[string][]byte
	entries  map[string]feedstore.Entry
	resolved []string
}

func (f *fixture) Lookup(_ context.Context, p string) (feedstore.Entry, error) {
	e, ok := f.entries[p]
	if !ok {
		return e, feedstore.ErrNotFound
	}
	return e, nil
}
func (f *fixture) Resolve(ctx context.Context, p string) (feedstore.Entry, []byte, error) {
	f.resolved = append(f.resolved, p)
	e, err := f.Lookup(ctx, p)
	return e, f.bodies[p], err
}
func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func manifestFixture() *fixture {
	f := &fixture{bodies: map[string][]byte{}, entries: map[string]feedstore.Entry{}}
	add := func(p, k string, b []byte) {
		f.bodies[p] = b
		f.entries[p] = feedstore.Entry{Ref: feedstore.Ref{SHA256: hash(b), Size: int64(len(b))}, Kind: k, MediaType: "application/json"}
	}
	for _, p := range []string{"briefs/2026-01.json", "briefs/2026-02.json", "cve-meta.json"} {
		add("output/"+p, "encrypted-envelope", []byte(`{"version":"1","published_at":"2026-12-12T00:00:00Z","checksum":"`+strings.Repeat("a", 64)+`","content":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}`))
	}
	add("output/changelog.json", "feed-metadata", []byte(`{"entries":[]}`))
	raw := fmt.Sprintf(` {"version":"future","ids":{"unchanged":["one"]},"segments":[{"path":"briefs/2026-01.json","checksum":%q,"brief_count":11},{"path":"briefs/2026-02.json","checksum":%q,"brief_count":2}],"cve_meta":{"path":"cve-meta.json","checksum":%q},"changelog":{"path":"changelog.json"}} `, f.entries["output/briefs/2026-01.json"].Ref.SHA256, f.entries["output/briefs/2026-02.json"].Ref.SHA256, f.entries["output/cve-meta.json"].Ref.SHA256)
	add(ManifestPath, "feed-metadata", []byte(raw))
	return f
}
func TestCompleteConsumerContract(t *testing.T) {
	f := manifestFixture()
	s, err := Validate(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if string(s.Manifest) != string(f.bodies[ManifestPath]) || len(s.Assets) != 5 {
		t.Fatalf("selection changed manifest or omitted assets: %+v", s)
	}
	if fmt.Sprint(f.resolved) != "[output/manifest.json]" {
		t.Fatalf("downloaded asset bodies: %v", f.resolved)
	}
	head := feedstore.Head{Schema: "feedstore-head-v1", Namespace: feedstore.Feed, Sequence: 7, Root: feedstore.Ref{SHA256: strings.Repeat("a", 64), Size: 123}}
	raw, err := s.Latest("https://feed.example", head)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Tag    string `json:"tag_name"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err = json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Tag != "snapshot-7-"+head.Root.SHA256 || len(got.Assets) != 5 || got.Assets[0].Name != "manifest.json" || got.Assets[1].URL != "https://feed.example/api/v1/snapshots/"+head.Root.SHA256+"/123/output/briefs/2026-01.json" {
		t.Fatalf("consumer contract: %s", raw)
	}
}
func TestSelectionRejectsInvalidMetadata(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*fixture)
	}{
		{"empty", func(f *fixture) { f.bodies[ManifestPath] = []byte(`{"segments":[]}`) }},
		{"duplicate", func(f *fixture) {
			f.bodies[ManifestPath] = []byte(strings.Replace(string(f.bodies[ManifestPath]), `"version":"future"`, `"version":"future","version":"duplicate"`, 1))
		}},
		{"nested duplicate", func(f *fixture) {
			f.bodies[ManifestPath] = []byte(strings.Replace(string(f.bodies[ManifestPath]), `"ids":{"unchanged":["one"]}`, `"ids":{"unchanged":["one"],"unchanged":["two"]}`, 1))
		}},
		{"trailing", func(f *fixture) { f.bodies[ManifestPath] = append(f.bodies[ManifestPath], []byte(` {}`)...) }},
		{"unsafe", func(f *fixture) {
			f.bodies[ManifestPath] = []byte(`{"segments":[{"path":"../escape","checksum":"x","brief_count":1}]}`)
		}},
		{"missing count", func(f *fixture) {
			f.bodies[ManifestPath] = []byte(fmt.Sprintf(`{"segments":[{"path":"briefs/2026-01.json","checksum":%q}]}`, f.entries["output/briefs/2026-01.json"].Ref.SHA256))
		}},
		{"missing", func(f *fixture) { delete(f.entries, "output/cve-meta.json") }},
		{"kind", func(f *fixture) {
			e := f.entries["output/cve-meta.json"]
			e.Kind = "public-input"
			f.entries["output/cve-meta.json"] = e
		}},
		{"hash", func(f *fixture) {
			e := f.entries["output/cve-meta.json"]
			e.Ref.SHA256 = strings.Repeat("a", 64)
			f.entries["output/cve-meta.json"] = e
		}},
		{"size", func(f *fixture) {
			e := f.entries["output/cve-meta.json"]
			e.Ref.Size = feedstore.MaxArtifact + 1
			f.entries["output/cve-meta.json"] = e
		}},
		{"manifest size", func(f *fixture) {
			e := f.entries[ManifestPath]
			e.Ref.Size = MaxManifest + 1
			f.entries[ManifestPath] = e
		}},
		{"manifest kind", func(f *fixture) { e := f.entries[ManifestPath]; e.Kind = "public-input"; f.entries[ManifestPath] = e }},
		{"basename collision", func(f *fixture) {
			f.bodies[ManifestPath] = []byte(fmt.Sprintf(`{"segments":[{"path":"briefs/2026-01.json","checksum":%q,"brief_count":1},{"path":"other/2026-01.json","checksum":%q,"brief_count":1}]}`, f.entries["output/briefs/2026-01.json"].Ref.SHA256, f.entries["output/briefs/2026-01.json"].Ref.SHA256))
			f.entries["output/other/2026-01.json"] = f.entries["output/briefs/2026-01.json"]
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := manifestFixture()
			original := f.entries[ManifestPath]
			tc.edit(f)
			// Model a verified catalog for schema/path cases, rather than accidentally
			// failing earlier because changing test JSON invalidated its reference.
			if f.entries[ManifestPath] == original {
				e := original
				e.Ref = feedstore.Ref{SHA256: hash(f.bodies[ManifestPath]), Size: int64(len(f.bodies[ManifestPath]))}
				f.entries[ManifestPath] = e
			}
			if _, err := Validate(context.Background(), f); err == nil {
				t.Fatal("accepted invalid selection")
			}
		})
	}
}
func TestOriginAndEncryptedEnvelope(t *testing.T) {
	for _, origin := range []string{"http://feed.example", "https://user:pass@feed.example", "https://feed.example/path", "https://feed.example?x=y", "https://feed.example#x", "//feed.example"} {
		if _, err := Origin(origin); err == nil {
			t.Errorf("accepted %q", origin)
		}
	}
	f := manifestFixture()
	for _, raw := range []string{`{"type":"feed-object","url":"https://evil"}`, `{}`, `{"version":"1","published_at":"today","checksum":"x","content":"a"}`} {
		if err := ValidateAsset(f.entries["output/cve-meta.json"], []byte(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	if err := ValidateAsset(f.entries["output/cve-meta.json"], f.bodies["output/cve-meta.json"]); err != nil {
		t.Fatal(err)
	}
}

func TestLatestRejectsOverflowAndPreservesEscapedNames(t *testing.T) {
	f := manifestFixture()
	s, err := Validate(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	h := feedstore.Head{Namespace: feedstore.Feed, Sequence: 1, Root: feedstore.Ref{SHA256: strings.Repeat("a", 64), Size: 123}}
	s.Assets = []Asset{{Path: "output/jorge-gonzález%2b.json"}}
	b, err := s.Latest("https://feed.example", h)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "jorge-gonz%C3%A1lez%252b.json") {
		t.Fatal(string(b))
	}
	s.Assets = make([]Asset, 20000)
	for i := range s.Assets {
		s.Assets[i].Path = "output/" + strings.Repeat("x", 100) + fmt.Sprint(i) + ".json"
	}
	if b, err = s.Latest("https://feed.example", h); err == nil || len(b) != 0 {
		t.Fatal("oversized metadata succeeded")
	}
	for _, origin := range []string{"https://feed.example/#", "https://feed.example/%2f", "https://feed.example:99999"} {
		if _, err = Origin(origin); err == nil {
			t.Errorf("accepted %s", origin)
		}
	}
}
