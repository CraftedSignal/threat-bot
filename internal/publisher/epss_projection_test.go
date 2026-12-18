package publisher

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestStorageEPSSRefreshProjectsSameAcceptedVersion(t *testing.T) {
	p, s, _, _ := storagePublisherFixture(t)
	p.UseSegmented = true
	raw := strings.ReplaceAll(outboxBriefYAML("epss-projection", "Vendor advisory"), "2026-02-20", "2026-12-11") + `affected_vendors: [Acme]
affected_products: [Acme Server]
cves:
  - id: CVE-2026-1234
    epss: 0.1
    epss_percentile: 0.5
    cvss: 9.8
    kev: false
    kev_status: "false"
`
	if err := p.Publish(raw); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	h, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	_, oldMD, err := s.Resolve(context.Background(), feedstore.Feed, h.Root, "site/content/briefs/2026-12-11-epss-projection.md")
	if err != nil {
		t.Fatal(err)
	}
	cache := epssCacheServing(t, "#model_version:v2025.03.14\ncve,epss,percentile\nCVE-2026-1234,0.9,0.99\n")
	if err = p.RefreshEPSS(cache, scraper.NewKEVCatalog(), EPSSRefreshConfig{Interval: time.Hour, MinScoreDelta: 0.01}, p.logger); err != nil {
		t.Fatal(err)
	}
	next, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	_, md, err := s.Resolve(context.Background(), feedstore.Feed, next.Root, "site/content/briefs/2026-12-11-epss-projection.md")
	if err != nil {
		t.Fatal(err)
	}
	if string(md) == string(oldMD) || !strings.Contains(string(md), "epss: 0.9") {
		t.Fatalf("public scores stayed stale: %s", md)
	}
	m, _, err := p.fetchManifest()
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := p.fetchManifestSegment(m.Segments[0])
	if err != nil {
		t.Fatal(err)
	}
	if c.Briefs[0].CVEs[0].EPSS != 0.9 || c.Briefs[0].CVEs[0].EPSSPercentile != 0.99 {
		t.Fatalf("paid score stale: %+v", c.Briefs[0])
	}
	if c.Briefs[0].Title != "Vendor advisory" || !strings.Contains(c.Briefs[0].Content, "analyst review") {
		t.Fatal("editorial fields changed")
	}
	_, stix, e := s.Resolve(context.Background(), feedstore.Feed, next.Root, "site/static/stix.json")
	if e != nil {
		t.Fatal(e)
	}
	var doc map[string]any
	if e = json.Unmarshal(stix, &doc); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(stix), `"x_craftedsignal_epss_max": 0.9`) {
		t.Fatalf("STIX stale: %s", stix)
	}
}

func TestStorageEPSSThresholdNoopRetainsHead(t *testing.T) {
	p, s, _, _ := storagePublisherFixture(t)
	p.UseSegmented = true
	raw := outboxBriefYAML("threshold", "Security advisory") + `cves:
  - id: CVE-2026-1234
    epss: 0.1
    epss_percentile: 0.5
    kev_status: "unknown"
`
	if err := p.Publish(raw); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	before, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	cache := epssCacheServing(t, "#model_version:v2025.03.14\ncve,epss,percentile\nCVE-2026-1234,0.105,0.51\n")
	if err := p.RefreshEPSS(cache, scraper.NewKEVCatalog(), EPSSRefreshConfig{MinScoreDelta: 0.01}, p.logger); err != nil {
		t.Fatal(err)
	}
	after, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	if before.Root != after.Root {
		t.Fatal("threshold no-op advanced data head")
	}
	m, _, err := p.fetchManifest()
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := p.fetchManifestSegment(m.Segments[0])
	if err != nil {
		t.Fatal(err)
	}
	if c.Briefs[0].CVEs[0].EPSS != 0.1 || c.Briefs[0].CVEs[0].EPSSPercentile != 0.5 {
		t.Fatal("unwritten threshold scores became visible")
	}
}

func TestRefreshEPSSDoesNotRepublishUnchangedBriefsFromChangedSegment(t *testing.T) {
	repo, p := newFakeFeedRepo(t)
	p.UseSegmented = true
	publishedAt := "2026-01-03T12:00:00Z"
	changed := NormalizePublicationMetadata(BundleBrief{
		ID: "changed-risk", Slug: "changed-risk", Title: "Changed risk", Summary: "Risk data changes.",
		Content: "## Overview\nRisk data changes.\n\n## Recommendation\nUpgrade Acme Server to the vendor-fixed release and restrict network access until remediation is complete.\n", PublishedAt: publishedAt,
		AffectedVendors: []string{"Acme"}, AffectedProducts: []string{"Acme Server"}, References: []string{"https://example.com/changed"},
		CVEs: []BundleCVE{{ID: "CVE-2026-1000", EPSS: 0.1, EPSSPercentile: 0.5, KEVStatus: "false"}},
	})
	unrelated := NormalizePublicationMetadata(BundleBrief{
		ID: "unrelated-legacy", Slug: "unrelated-legacy", Title: "Current canonical title", Summary: "An unrelated legacy brief.",
		Content: "## Overview\nAn unrelated legacy brief.\n\n## Recommendation\nReview the cited advisory.\n", PublishedAt: publishedAt,
		AffectedVendors: []string{"Example"}, AffectedProducts: []string{"Example Product"}, References: []string{"https://example.com/unrelated"},
	})
	repo.putSegment(t, "2026-01", changed, unrelated)
	repo.putJSON(t, manifestPath, &SegmentManifest{Version: "v1", Segments: []SegmentEntry{{Path: "briefs/2026-01.json", BriefCount: 2}}})

	changedPage, err := briefToMarkdown(changed)
	if err != nil {
		t.Fatal(err)
	}
	legacyPageBrief := unrelated
	legacyPageBrief.Title = "Legacy public title"
	legacyPage, err := briefToMarkdown(legacyPageBrief)
	if err != nil {
		t.Fatal(err)
	}
	repo.files[publicMarkdownPath(changed)] = changedPage
	repo.files[publicMarkdownPath(unrelated)] = legacyPage

	cache := epssCacheServing(t, "cve,epss,percentile\nCVE-2026-1000,0.9,0.99\n")
	if err := p.RefreshEPSS(cache, scraper.NewKEVCatalog(), EPSSRefreshConfig{MinScoreDelta: 0.01}, p.logger); err != nil {
		t.Fatal(err)
	}
	if got := repo.files[publicMarkdownPath(unrelated)]; !bytes.Equal(got, legacyPage) {
		t.Fatal("EPSS refresh rewrote an unchanged brief from the same segment")
	}
	if got := string(repo.files[publicMarkdownPath(changed)]); !strings.Contains(got, "epss: 0.9") {
		t.Fatalf("changed brief was not projected: %s", got)
	}
}

type failEPSSProjectionUpload struct{ mode string }

func (f failEPSSProjectionUpload) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPost {
		raw, e := io.ReadAll(r.Body)
		if e != nil {
			return nil, e
		}
		r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(raw))
		fail := f.mode == "markdown" && bytes.HasPrefix(raw, []byte("---\n")) || f.mode == "stix" && bytes.Contains(raw, []byte(`"type": "bundle"`))
		if fail {
			return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("required projection failure")), Header: make(http.Header), Request: r}, nil
		}
	}
	return http.DefaultTransport.RoundTrip(r)
}
func TestStorageEPSSRequiredProjectionFailureRetainsHeadAndRetries(t *testing.T) {
	for _, mode := range []string{"markdown", "stix"} {
		t.Run(mode, func(t *testing.T) {
			p, s, db, endpoint := storagePublisherFixture(t)
			p.UseSegmented = true
			raw := strings.ReplaceAll(outboxBriefYAML("epss-failure", "Security advisory"), "2026-02-20", "2026-12-11") + `tags: [editorial-tag]
references: [https://www.cisa.gov/known-exploited-vulnerabilities-catalog]
cves:
  - id: CVE-2026-1234
    epss: 0.1
    epss_percentile: 0.5
    kev_status: "false"
`
			if err := p.Publish(raw); err != nil {
				t.Fatal(err)
			}
			if err := p.Flush(); err != nil {
				t.Fatal(err)
			}
			before, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
			broken, e := feedstore.NewTestStore("test", endpoint, func(context.Context) (string, error) { return "test", nil }, &http.Client{Transport: failEPSSProjectionUpload{mode}})
			if e != nil {
				t.Fatal(e)
			}
			p.feedStore = broken
			cache := epssCacheServing(t, "#model_version:v2025.03.14\ncve,epss,percentile\nCVE-2026-1234,0.9,0.99\n")
			kev := scraper.NewKEVCatalog()
			if e = kev.Replace([]string{"CVE-2026-1234"}); e != nil {
				t.Fatal(e)
			}
			cfg := EPSSRefreshConfig{MinScoreDelta: 0.01}
			if e = p.RefreshEPSS(cache, kev, cfg, p.logger); e == nil {
				t.Fatal("required projection error hidden")
			}
			after, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
			if after.Root != before.Root {
				t.Fatal("failed EPSS projection advanced head")
			}
			if a, e := db.UnresolvedPublicationAttempt("feed"); e != nil || a != nil {
				t.Fatalf("pre-CAS failure retained unresolved attempt %+v %v", a, e)
			}
			p.feedStore = s
			if e = p.RefreshEPSS(cache, kev, cfg, p.logger); e != nil {
				t.Fatal(e)
			}
			m, _, e := p.fetchManifest()
			if e != nil {
				t.Fatal(e)
			}
			c, _, e := p.fetchManifestSegment(m.Segments[0])
			if e != nil {
				t.Fatal(e)
			}
			b := c.Briefs[0]
			if b.CVEs[0].EPSS != 0.9 || !b.CVEs[0].KEV || b.CVEs[0].KEVStatus != "true" || b.Revision != 2 {
				t.Fatalf("retry wrong accepted version: %+v", b)
			}
			if len(b.Tags) != 1 || b.Tags[0] != "editorial-tag" {
				t.Fatal("editorial tags changed")
			}
			if m.CVEMeta == nil {
				t.Fatal("missing CVE metadata")
			}
			metaRaw, _, e := p.fetchJSONFile(cveMetadataPath)
			if e != nil {
				t.Fatal(e)
			}
			var envelope BundleManifest
			if e = json.Unmarshal(metaRaw, &envelope); e != nil {
				t.Fatal(e)
			}
			plain, e := openManifest(&envelope, p.publicKey)
			if e != nil {
				t.Fatal(e)
			}
			var meta CVEMetadata
			if e = json.Unmarshal(plain, &meta); e != nil {
				t.Fatal(e)
			}
			score := meta.Scores["CVE-2026-1234"]
			if score.EPSS != 0.9 || score.EPSSPercentile != 0.99 || !score.KEV {
				t.Fatalf("metadata differs %+v", score)
			}
		})
	}
}

func TestStorageEPSSThresholdConflictFailsClosed(t *testing.T) {
	p, s, _, _ := storagePublisherFixture(t)
	m := NewSegmentManifest()
	m.Version = "1"
	if err := p.withAtomicPublication("seed threshold conflict", func() error {
		for i, month := range []string{"2025-10", "2025-11"} {
			score := 0.1
			if i == 1 {
				score = 0.9
			}
			b := BundleBrief{ID: month, Slug: month, Title: "Security advisory", PublishedAt: month + "-01T00:00:00Z", Content: "## Overview\nSecurity notice for analyst review.\n\n## Recommendation\nReview the cited advisory and assess affected assets before remediation.\n", CVEs: []BundleCVE{{ID: "CVE-2025-1234", EPSS: score, EPSSPercentile: 0.5, KEVStatus: "false"}}}
			env, e := EncryptSegment(&SegmentContent{Briefs: []BundleBrief{b}}, "1", "2026-12-12T00:00:00Z", p.publicKey)
			if e != nil {
				return e
			}
			checksum, e := p.putFile("output/"+segmentPath(month), env, "", "")
			if e != nil {
				return e
			}
			m.Segments = append(m.Segments, SegmentEntry{Path: segmentPath(month), Checksum: checksum, BriefCount: 1})
		}
		return p.putJSONFile(manifestPath, m, "", "")
	}); err != nil {
		t.Fatal(err)
	}
	before, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	cache := epssCacheServing(t, "#model_version:v2025.03.14\ncve,epss,percentile\nCVE-2025-1234,0.105,0.51\n")
	if err := p.RefreshEPSS(cache, scraper.NewKEVCatalog(), EPSSRefreshConfig{MinScoreDelta: 0.01}, p.logger); err == nil {
		t.Fatal("inconsistent accepted threshold scores committed")
	}
	after, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	if before.Root != after.Root {
		t.Fatal("threshold conflict advanced head")
	}
}
