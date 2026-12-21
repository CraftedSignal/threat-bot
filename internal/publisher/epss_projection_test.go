package publisher

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"gopkg.in/yaml.v3"
	"io"
	"net/http"
	"reflect"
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

// Exercise legacy accepted conflicts through the complete refresh transaction.
// A current source can repair them; an unavailable authority must still abort.
func TestStorageEPSSReconcilesAcceptedDuplicateRisk(t *testing.T) {
	const sharedID = "CVE-2026-35569"
	const unrelatedID = "CVE-2026-1234"
	first := BundleCVE{ID: sharedID, CVSS: 8.7, KEVStatus: "false"}
	second := BundleCVE{ID: sharedID, EPSS: 0.00032, EPSSPercentile: 0.0922, CVSS: 6.1, KEVStatus: "false"}
	for _, tc := range []struct {
		name                                 string
		first, second                        BundleCVE
		score                                string
		kevKnown, invalidCoverage, wantError bool
		changed                              int
	}{
		{name: "conflicting_below_threshold", first: first, second: second, score: "0.00355,0.30892", kevKnown: true, changed: 2},
		{name: "equal_below_threshold", first: second, second: second, score: "0.00355,0.30892", kevKnown: true},
		{name: "percentile_only", first: BundleCVE{ID: sharedID, EPSS: 0.00355, CVSS: 8.7, KEVStatus: "false"}, second: BundleCVE{ID: sharedID, EPSS: 0.00355, EPSSPercentile: 0.0922, CVSS: 6.1, KEVStatus: "false"}, score: "0.00355,0.30892", kevKnown: true, changed: 2},
		{name: "already_current_occurrence", first: first, second: BundleCVE{ID: sharedID, EPSS: 0.00355, EPSSPercentile: 0.30892, CVSS: 6.1, KEVStatus: "false"}, score: "0.00355,0.30892", kevKnown: true, changed: 1},
		{name: "known_kev_conflict", first: BundleCVE{ID: sharedID, EPSS: 0.00355, EPSSPercentile: 0.30892, CVSS: 8.7, KEV: true, KEVStatus: "true"}, second: BundleCVE{ID: sharedID, EPSS: 0.00355, EPSSPercentile: 0.30892, CVSS: 6.1, KEVStatus: "false"}, score: "0.00355,0.30892", kevKnown: true, changed: 1},
		{name: "mixed_kev_status_updates_peer", first: BundleCVE{ID: sharedID, EPSS: 0.00032, EPSSPercentile: 0.0922, CVSS: 8.7, KEVStatus: "unknown"}, second: second, score: "0.00355,0.30892", kevKnown: true, changed: 2},
		{name: "mixed_kev_status_catalog_unknown", first: BundleCVE{ID: sharedID, EPSS: 0.00032, EPSSPercentile: 0.0922, CVSS: 8.7, KEVStatus: "unknown"}, second: second, score: "0.00355,0.30892"},
		{name: "source_unavailable", first: first, second: second, kevKnown: true, wantError: true},
		{name: "unknown_kev_conflict", first: BundleCVE{ID: sharedID, CVSS: 8.7, KEV: true, KEVStatus: "true"}, second: second, score: "0.00355,0.30892", wantError: true},
		{name: "held_conflicting_accepted_risk_fails_closed", first: first, second: second, score: "0.00355,0.30892", kevKnown: true, invalidCoverage: true, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, store, _, _ := storagePublisherFixture(t)
			p.UseSegmented = true
			accepted := []BundleBrief{}
			manifest := NewSegmentManifest()
			manifest.Version = "1"
			if err := p.withAtomicPublication("seed accepted duplicate risk", func() error {
				for i, month := range []string{"2026-10", "2026-11"} {
					cve := tc.first
					if i == 1 {
						cve = tc.second
					}
					b := NormalizePublicationMetadata(BundleBrief{
						ID: month, Slug: month, EventID: month, Title: "Acme security advisory", Summary: "A vendor security update requires analyst review.",
						PublishedAt: month + "-01T00:00:00Z", Source: "nvd", AffectedVendors: []string{"Acme"}, AffectedProducts: []string{"Acme Server"}, References: []string{"https://example.com/security/advisory"},
						Content:  "## Overview\nThe vendor has issued a security update for affected Acme Server installations.\n\n## Recommendation\nUpgrade Acme Server to the vendor-fixed release and restrict network access until remediation is complete.\n",
						CVEs:     []BundleCVE{cve, {ID: unrelatedID, EPSS: 0.2, EPSSPercentile: 0.5, CVSS: 5.3, KEVStatus: "false"}},
						Priority: "medium", PriorityScore: 3, PrioritySignals: []string{"medium_confidence_source", "watchlist_match"},
					})
					if tc.invalidCoverage && i == 1 {
						b.TTPs = []BundleTTP{{TechniqueID: "T1190", Evidence: "The cited advisory identifies exposure in a server-side web application."}}
					}
					accepted = append(accepted, b)
					env, err := EncryptSegment(&SegmentContent{Briefs: []BundleBrief{b}}, "1", "2026-12-12T00:00:00Z", p.publicKey)
					if err != nil {
						return err
					}
					checksum, err := p.putFile("output/"+segmentPath(month), env, "", "")
					if err != nil {
						return err
					}
					manifest.Segments = append(manifest.Segments, SegmentEntry{Path: segmentPath(month), Checksum: checksum, BriefCount: 1})
					md, err := briefToMarkdown(b)
					if err != nil {
						return err
					}
					if _, err = p.stageStorageFile(publicMarkdownPath(b), md); err != nil {
						return err
					}
				}
				return p.putJSONFile(manifestPath, manifest, "", "")
			}); err != nil {
				t.Fatal(err)
			}
			before, _, err := store.ReadHead(context.Background(), feedstore.Feed)
			if err != nil {
				t.Fatal(err)
			}
			csv := "cve,epss,percentile\n" + unrelatedID + ",0.205,0.51\n"
			if tc.score != "" {
				csv += sharedID + "," + tc.score + "\n"
			}
			cache := epssCacheServing(t, csv)
			kev := scraper.NewKEVCatalog()
			if tc.kevKnown {
				if err := kev.Replace([]string{"CVE-2026-9999"}); err != nil {
					t.Fatal(err)
				}
			}
			err = p.RefreshEPSS(cache, kev, EPSSRefreshConfig{MinScoreDelta: 0.01}, p.logger)
			after, _, headErr := store.ReadHead(context.Background(), feedstore.Feed)
			if headErr != nil {
				t.Fatal(headErr)
			}
			if tc.wantError {
				if err == nil {
					t.Fatal("unresolved risk or required public failure was accepted")
				}
				// Holding an editorial failure cannot make conflicting accepted
				// risk consistent; the final shared equality gate still aborts.
				if !strings.Contains(err.Error(), "accepted CVE risk data conflicts") {
					t.Fatalf("wrong failure boundary: %v", err)
				}
				if before.Root != after.Root {
					t.Fatal("failed reconciliation advanced the accepted head")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if (before.Root != after.Root) != (tc.changed > 0) {
				t.Fatal("head advancement differs from expected changed occurrences")
			}
			current, _, err := p.fetchManifest()
			if err != nil {
				t.Fatal(err)
			}
			changed := 0
			for i, entry := range current.Segments {
				segment, _, err := p.fetchManifestSegment(entry)
				if err != nil {
					t.Fatal(err)
				}
				got := segment.Briefs[0]
				want := accepted[i]
				if tc.changed > 0 {
					want.CVEs = append([]BundleCVE(nil), want.CVEs...)
					want.CVEs[0].EPSS = 0.00355
					want.CVEs[0].EPSSPercentile = 0.30892
					want.CVEs[0].KEV = false
					want.CVEs[0].KEVStatus = "false"
				}
				if !reflect.DeepEqual(got.CVEs, want.CVEs) {
					t.Fatalf("accepted CVE fields differ: got %+v want %+v", got.CVEs, want.CVEs)
				}
				didChange := !reflect.DeepEqual(accepted[i].CVEs, want.CVEs)
				if didChange {
					changed++
					if got.Revision != 2 || len(got.RevisionHistory) != 1 || !got.RevisionHistory[0].Maintenance {
						t.Fatal("changed occurrence lacks exactly one maintenance revision")
					}
				} else if got.Revision != 1 || len(got.RevisionHistory) != 0 {
					t.Fatal("already accepted occurrence acquired a false revision")
				}
				editorial := got
				editorial.CVEs = accepted[i].CVEs
				editorial.Priority = accepted[i].Priority
				editorial.PriorityScore = accepted[i].PriorityScore
				editorial.PrioritySignals = accepted[i].PrioritySignals
				editorial.Revision = accepted[i].Revision
				editorial.RevisionHistory = accepted[i].RevisionHistory
				if !reflect.DeepEqual(editorial, accepted[i]) {
					t.Fatal("risk reconciliation changed source or editorial fields")
				}
				_, md, err := store.Resolve(context.Background(), feedstore.Feed, after.Root, publicMarkdownPath(got))
				if err != nil {
					t.Fatal(err)
				}
				var public publicBriefFrontmatter
				parts := bytes.SplitN(md, []byte("---"), 3)
				if len(parts) != 3 || yaml.Unmarshal(parts[1], &public) != nil {
					t.Fatal("accepted public Markdown invalid")
				}
				if public.Revision != got.Revision || public.Date != got.PublishedAt || public.Lastmod != got.Lastmod || public.CVEs[0].EPSS != got.CVEs[0].EPSS || public.CVEs[0].CVSS != got.CVEs[0].CVSS || public.Exploited {
					t.Fatal("public and private accepted versions differ")
				}
			}
			if changed != tc.changed {
				t.Fatalf("changed occurrences=%d want %d", changed, tc.changed)
			}
			if tc.changed == 0 {
				return
			}
			raw, _, err := p.fetchJSONFile(cveMetadataPath)
			if err != nil {
				t.Fatal(err)
			}
			var envelope BundleManifest
			if json.Unmarshal(raw, &envelope) != nil {
				t.Fatal("accepted shared metadata envelope invalid")
			}
			plain, err := openManifest(&envelope, p.publicKey)
			if err != nil {
				t.Fatal(err)
			}
			var meta CVEMetadata
			if json.Unmarshal(plain, &meta) != nil {
				t.Fatal("accepted shared metadata invalid")
			}
			score := meta.Scores[sharedID]
			if score.EPSS != 0.00355 || score.EPSSPercentile != 0.30892 || score.KEV {
				t.Fatalf("shared metadata differs: %+v", score)
			}
		})
	}
}

func TestEPSSReconciliationRespectsEditorialHoldsOnEveryAttempt(t *testing.T) {
	repo, p := newFakeFeedRepo(t)
	p.UseSegmented = true
	const heldID = "CVE-2026-35569"
	const goodID = "CVE-2026-1001"
	recent := time.Now().UTC().Add(-24 * time.Hour)
	currentMonth := recent.Format("2006-01")
	bad := epssIncidentBrief("held-prospective-bad", "2024-01-03T12:00:00Z", heldID)
	bad.CVEs[0].EPSS = 0.00032
	bad.CVEs[0].EPSSPercentile = 0.0922
	bad.CVEs[0].KEVStatus = "unknown"
	peer := epssIncidentBrief("held-prospective-peer", recent.Format(time.RFC3339), heldID)
	peer.CVEs[0].EPSS = 0.00032
	peer.CVEs[0].EPSSPercentile = 0.0922
	good := epssIncidentBrief("unrelated-reconciliation", recent.Format(time.RFC3339), goodID)
	repo.putSegment(t, "2024-01", bad)
	repo.putSegment(t, currentMonth, peer, good)
	repo.putJSON(t, manifestPath, &SegmentManifest{Version: "v1", Segments: []SegmentEntry{{Path: "briefs/2024-01.json", BriefCount: 1}, {Path: "briefs/" + currentMonth + ".json", BriefCount: 2}}})
	oldPages := map[string][]byte{}
	for _, b := range []BundleBrief{bad, peer, good} {
		page, err := briefToMarkdown(b)
		if err != nil {
			t.Fatal(err)
		}
		repo.files[publicMarkdownPath(b)] = page
		oldPages[b.ID] = append([]byte(nil), page...)
	}
	cache := epssCacheServing(t, "cve,epss,percentile\n"+heldID+",0.00355,0.30892\n"+goodID+",0.8,0.9\n")
	kev := scraper.NewKEVCatalog()
	if err := kev.Replace([]string{"CVE-2026-9999"}); err != nil {
		t.Fatal(err)
	}
	if err := p.RefreshEPSS(cache, kev, EPSSRefreshConfig{MinScoreDelta: 0.01}, p.logger); err != nil {
		t.Fatal(err)
	}
	acceptedBad := repo.segment(t, "2024-01").Briefs[0]
	acceptedCurrent := repo.segment(t, currentMonth).Briefs
	if !reflect.DeepEqual(acceptedBad, bad) || !reflect.DeepEqual(acceptedCurrent[0], peer) {
		t.Fatal("held reconciliation group changed its accepted risk or version")
	}
	for _, b := range []BundleBrief{bad, peer} {
		if !bytes.Equal(repo.files[publicMarkdownPath(b)], oldPages[b.ID]) {
			t.Fatal("held reconciliation group public page changed")
		}
	}
	if acceptedCurrent[1].CVEs[0].EPSS != 0.8 || acceptedCurrent[1].Revision != 2 {
		t.Fatal("unrelated accepted update was not published exactly once")
	}
	assertEPSSProjections(t, repo.files[cveMetadataPath], repo.files["site/static/stix.json"], map[string]float64{heldID: 0.00032, goodID: 0.8}, map[string]float64{peer.ID: 0.00032, good.ID: 0.8})
	repo.mu.Lock()
	defer repo.mu.Unlock()
	if repo.refUpdates != 1 {
		t.Fatalf("accepted branch advanced %d times, want one", repo.refUpdates)
	}
	starts := []int{}
	for i, request := range repo.requests {
		if request == "GET git/ref/heads/main" {
			starts = append(starts, i)
		}
	}
	if len(starts) != 2 {
		t.Fatalf("atomic attempts=%d, want editorial attempt plus clean retry", len(starts))
	}
	for attempt, start := range starts {
		end := len(repo.requests)
		if attempt+1 < len(starts) {
			end = starts[attempt+1]
		}
		reads := 0
		for _, request := range repo.requests[start:end] {
			if strings.HasPrefix(request, "PUT output/briefs/") {
				break
			}
			if request == "GET output/briefs/2024-01.json" || request == "GET output/briefs/"+currentMonth+".json" {
				reads++
			}
		}
		want := 3 + attempt
		if reads != want {
			t.Fatalf("attempt %d segment reads before first staged segment=%d, want %d from fresh prepass then streaming refresh", attempt, reads, want)
		}
	}
}
