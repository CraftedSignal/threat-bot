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
		{"empty", func(f *fixture) { f.bodies[ManifestPath] = []byte(`{"version":"1","segments":[]}`) }},
		{"duplicate", func(f *fixture) {
			f.bodies[ManifestPath] = []byte(strings.Replace(string(f.bodies[ManifestPath]), `"version":"future"`, `"version":"future","version":"duplicate"`, 1))
		}},
		{"nested duplicate", func(f *fixture) {
			f.bodies[ManifestPath] = []byte(strings.Replace(string(f.bodies[ManifestPath]), `"ids":{"unchanged":["one"]}`, `"ids":{"unchanged":["one"],"unchanged":["two"]}`, 1))
		}},
		{"trailing", func(f *fixture) { f.bodies[ManifestPath] = append(f.bodies[ManifestPath], []byte(` {}`)...) }},
		{"unsafe", func(f *fixture) {
			f.bodies[ManifestPath] = []byte(`{"version":"1","segments":[{"path":"../escape","checksum":"x","brief_count":1}]}`)
		}},
		{"missing count", func(f *fixture) {
			f.bodies[ManifestPath] = []byte(fmt.Sprintf(`{"version":"1","segments":[{"path":"briefs/2026-01.json","checksum":%q}]}`, f.entries["output/briefs/2026-01.json"].Ref.SHA256))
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
			f.bodies[ManifestPath] = []byte(fmt.Sprintf(`{"version":"1","segments":[{"path":"briefs/2026-01.json","checksum":%q,"brief_count":1},{"path":"other/2026-01.json","checksum":%q,"brief_count":1}]}`, f.entries["output/briefs/2026-01.json"].Ref.SHA256, f.entries["output/briefs/2026-01.json"].Ref.SHA256))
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

// The historical optional-path spelling is literal. Checksums are the SHA-256
// of the fixed 184-byte envelope fixture, independently calculated before use.
const legacyManifest = ` {"version":"e78-compatible","ids":{"unchanged":["one"]},"segments":[{"path":"briefs/2026-01.json","checksum":"8021fdaef9750925b327292d1f82c7441672c82628caebfc845625b20adc423f","brief_count":11},{"path":"briefs/2026-02.json","checksum":"8021fdaef9750925b327292d1f82c7441672c82628caebfc845625b20adc423f","brief_count":2}],"cve_meta":{"path":"output/cve-metadata.json","checksum":"8021fdaef9750925b327292d1f82c7441672c82628caebfc845625b20adc423f"},"changelog":{"path":"output/changelog.json"}} `

func (f *fixture) setManifest(raw string) {
	f.bodies[ManifestPath] = []byte(raw)
	e := f.entries[ManifestPath]
	e.Ref = feedstore.Ref{SHA256: hash([]byte(raw)), Size: int64(len(raw))}
	f.entries[ManifestPath] = e
}
func legacyFixture() *fixture {
	f := manifestFixture()
	f.entries["output/cve-metadata.json"] = f.entries["output/cve-meta.json"]
	f.bodies["output/cve-metadata.json"] = f.bodies["output/cve-meta.json"]
	delete(f.entries, "output/cve-meta.json")
	delete(f.bodies, "output/cve-meta.json")
	f.setManifest(legacyManifest)
	return f
}
func TestLegacyOptionalPathsSelectOnceAndPreserveManifest(t *testing.T) {
	for _, relative := range []bool{false, true} {
		t.Run(fmt.Sprint("relative=", relative), func(t *testing.T) {
			f := legacyFixture()
			if relative {
				f.setManifest(strings.ReplaceAll(legacyManifest, `"path":"output/`, `"path":"`))
			}
			selection, err := Validate(context.Background(), f)
			if err != nil {
				t.Fatal(err)
			}
			if string(selection.Manifest) != string(f.bodies[ManifestPath]) {
				t.Fatal("manifest bytes changed")
			}
			var paths []string
			for _, a := range selection.Assets {
				paths = append(paths, a.Path)
			}
			if fmt.Sprint(paths) != "[output/manifest.json output/briefs/2026-01.json output/briefs/2026-02.json output/cve-metadata.json output/changelog.json]" {
				t.Fatal(paths)
			}
			if fmt.Sprint(f.resolved) != "[output/manifest.json]" {
				t.Fatalf("fetched optional bodies: %v", f.resolved)
			}
		})
	}
}
func TestLegacyPathNormalizationRejectsAliasesAndDoubledPrefixes(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"CVE doubled", `"path":"output/cve-metadata.json"`, `"path":"output/output/cve-metadata.json"`},
		{"changelog doubled", `"path":"output/changelog.json"`, `"path":"output/output/changelog.json"`},
		{"segment prefix", `"path":"briefs/2026-01.json"`, `"path":"output/briefs/2026-01.json"`},
		{"CVE legacy alias", `"path":"output/cve-metadata.json"`, `"path":"output/briefs/2026-01.json"`},
		{"CVE relative alias", `"path":"output/cve-metadata.json"`, `"path":"briefs/2026-01.json"`},
		{"changelog alias", `"path":"output/changelog.json"`, `"path":"cve-metadata.json"`},
		{"basename collision", `"path":"output/cve-metadata.json"`, `"path":"other/2026-01.json"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := legacyFixture()
			f.setManifest(strings.Replace(legacyManifest, tc.from, tc.to, 1))
			// Decoys make the former unconditional output/ prepend resolve successfully;
			// unsafe aliases must be rejected even when nested keys happen to exist.
			for _, p := range []string{"output/output/cve-metadata.json", "output/output/output/cve-metadata.json", "output/output/briefs/2026-01.json", "output/other/2026-01.json"} {
				f.entries[p] = f.entries["output/cve-metadata.json"]
			}
			for _, p := range []string{"output/output/changelog.json", "output/output/output/changelog.json"} {
				f.entries[p] = f.entries["output/changelog.json"]
			}
			if _, err := Validate(context.Background(), f); err == nil {
				t.Fatal("accepted optional/segment path alias")
			}
		})
	}
}

func TestLegacyOptionalPathsRemainOpaqueWithoutFallback(t *testing.T) {
	t.Run("percent remains literal", func(t *testing.T) {
		f := legacyFixture()
		f.setManifest(strings.Replace(legacyManifest, `"path":"output/cve-metadata.json"`, `"path":"output/cve%2b.json"`, 1))
		f.entries["output/cve%2b.json"] = f.entries["output/cve-metadata.json"]
		selection, err := Validate(context.Background(), f)
		if err != nil {
			t.Fatal(err)
		}
		if selection.Assets[3].Path != "output/cve%2b.json" {
			t.Fatal("decoded literal percent filename")
		}
	})
	t.Run("missing canonical rejects nested decoy", func(t *testing.T) {
		f := legacyFixture()
		f.entries["output/output/cve-metadata.json"] = f.entries["output/cve-metadata.json"]
		delete(f.entries, "output/cve-metadata.json")
		if _, err := Validate(context.Background(), f); err == nil {
			t.Fatal("fell back to nested optional path")
		}
	})
}

func TestSelectionRejectsCaseVariantTopLevelKeys(t *testing.T) {
	for _, unknown := range []string{
		`"Segments":[{"path":"other.json","checksum":"8021fdaef9750925b327292d1f82c7441672c82628caebfc845625b20adc423f","brief_count":1}]`,
		`"CVE_META":null`, `"Changelog":null`, `"SEGMENTS":"unknown future value"`, `"Version":"other"`, `"ſegments":null`,
	} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/after=%v", strings.SplitN(unknown, ":", 2)[0], after), func(t *testing.T) {
				f := manifestFixture()
				f.entries["output/other.json"] = f.entries["output/cve-meta.json"]
				raw := strings.TrimSpace(string(f.bodies[ManifestPath]))
				if after {
					raw = strings.TrimSuffix(raw, "}") + "," + unknown + "}"
				} else {
					raw = "{" + unknown + "," + strings.TrimPrefix(raw, "{")
				}
				f.setManifest(raw)
				if _, err := Validate(context.Background(), f); err == nil {
					t.Fatal("ambiguous top-level case alias accepted for unchanged consumer")
				}
			})
		}
	}
}
func TestSelectionRejectsCaseVariantNestedKeys(t *testing.T) {
	segment := `{"path":"briefs/2026-01.json","checksum":"8021fdaef9750925b327292d1f82c7441672c82628caebfc845625b20adc423f","brief_count":11}`
	cve := `{"path":"cve-meta.json","checksum":"8021fdaef9750925b327292d1f82c7441672c82628caebfc845625b20adc423f"}`
	changelog := `{"path":"changelog.json"}`
	for _, tc := range []struct{ name, object, unknown string }{
		{"segment path", segment, `"Path":"other.json"`},
		{"segment checksum", segment, `"Checksum":"bad"`},
		{"segment count", segment, `"Brief_Count":-1`},
		{"CVE path", cve, `"PATH":"other.json"`},
		{"CVE checksum", cve, `"CHECKSUM":"bad"`},
		{"changelog path", changelog, `"Path":"other.json"`},
		{"changelog checksum", changelog, `"Checksum":"unknown"`},
	} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/after=%v", tc.name, after), func(t *testing.T) {
				f := manifestFixture()
				f.entries["output/other.json"] = f.entries["output/cve-meta.json"]
				replacement := "{" + tc.unknown + "," + strings.TrimPrefix(tc.object, "{")
				if after {
					replacement = strings.TrimSuffix(tc.object, "}") + "," + tc.unknown + "}"
				}
				raw := strings.Replace(string(f.bodies[ManifestPath]), tc.object, replacement, 1)
				f.setManifest(raw)
				if _, err := Validate(context.Background(), f); err == nil {
					t.Fatal("ambiguous nested case alias accepted for unchanged consumer")
				}
			})
		}
	}
}
func TestSelectionCaseVariantsCannotSupplyRequiredKeys(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"segments", `"segments":`, `"Segments":`},
		{"segment path", `"path":"briefs/2026-01.json"`, `"Path":"briefs/2026-01.json"`},
		{"segment checksum", `"checksum":"8021fdaef9750925b327292d1f82c7441672c82628caebfc845625b20adc423f"`, `"Checksum":"8021fdaef9750925b327292d1f82c7441672c82628caebfc845625b20adc423f"`},
		{"segment count", `"brief_count":11`, `"Brief_Count":11`},
		{"CVE path", `"path":"cve-meta.json"`, `"Path":"cve-meta.json"`},
		{"changelog path", `"path":"changelog.json"`, `"Path":"changelog.json"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := manifestFixture()
			f.setManifest(strings.Replace(string(f.bodies[ManifestPath]), tc.from, tc.to, 1))
			if _, err := Validate(context.Background(), f); err == nil {
				t.Fatal("case variant supplied missing canonical field")
			}
		})
	}
}

func TestProductionConsumerSelectionAgreementOrRejection(t *testing.T) {
	// This is the deployed consumer's encoding/json struct-decoding shape, not
	// the reader's exact-key parser. Accepted original bytes must agree with it.
	type consumerAsset struct {
		Path     string `json:"path"`
		Checksum string `json:"checksum"`
	}
	type consumerSegment struct {
		Path     string `json:"path"`
		Checksum string `json:"checksum"`
		Count    int    `json:"brief_count"`
	}
	type consumerManifest struct {
		Version   string            `json:"version"`
		Segments  []consumerSegment `json:"segments"`
		CVE       *consumerAsset    `json:"cve_meta"`
		Changelog *consumerAsset    `json:"changelog"`
	}
	for _, tc := range []struct {
		name, raw string
		reject    bool
	}{
		{"canonical legacy", legacyManifest, false},
		{"canonical relative", strings.ReplaceAll(legacyManifest, `"path":"output/`, `"path":"`), false},
		{"other unknown fields preserved", strings.Replace(legacyManifest, `"version":"e78-compatible"`, `"version":"e78-compatible","future":{"Path":"ignored","Version":"also ignored"},"annotation":"preserved"`, 1), false},
		{"case alias before", strings.Replace(legacyManifest, `"version":"e78-compatible"`, `"Version":"other","version":"e78-compatible"`, 1), true},
		{"case alias after", strings.Replace(legacyManifest, `"version":"e78-compatible"`, `"version":"e78-compatible","Version":"other"`, 1), true},
		{"blank version", strings.Replace(legacyManifest, `"version":"e78-compatible"`, `"version":" \t\n"`, 1), true},
		{"missing version", strings.Replace(legacyManifest, `"version":"e78-compatible",`, "", 1), true},
		{"case-only version", strings.Replace(legacyManifest, `"version":`, `"Version":`, 1), true},
		{"null version", strings.Replace(legacyManifest, `"version":"e78-compatible"`, `"version":null`, 1), true},
		{"numeric version", strings.Replace(legacyManifest, `"version":"e78-compatible"`, `"version":1`, 1), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := legacyFixture()
			f.setManifest(tc.raw)
			selection, err := Validate(context.Background(), f)
			if tc.reject {
				if err == nil {
					t.Fatal("manifest accepted despite production consumer ambiguity/invalid version")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var consumer consumerManifest
			if err = json.Unmarshal(selection.Manifest, &consumer); err != nil {
				t.Fatal(err)
			}
			if strings.TrimSpace(consumer.Version) == "" || len(consumer.Segments) == 0 {
				t.Fatal("production consumer rejects accepted raw manifest")
			}
			paths := []string{ManifestPath}
			checksums := []string{""}
			for _, segment := range consumer.Segments {
				paths = append(paths, "output/"+segment.Path)
				checksums = append(checksums, segment.Checksum)
			}
			for _, optional := range []*consumerAsset{consumer.CVE, consumer.Changelog} {
				if optional != nil {
					paths = append(paths, "output/"+strings.TrimPrefix(optional.Path, "output/"))
					checksums = append(checksums, optional.Checksum)
				}
			}
			if len(paths) != len(selection.Assets) {
				t.Fatal("consumer/reader selection length differs")
			}
			for i, a := range selection.Assets {
				if a.Path != paths[i] || (checksums[i] != "" && a.Entry.Ref.SHA256 != checksums[i]) {
					t.Fatalf("consumer/reader selection differs: %v vs %v", paths, selection.Assets)
				}
			}
			if string(selection.Manifest) != tc.raw {
				t.Fatal("original raw manifest rewritten")
			}
		})
	}
}
