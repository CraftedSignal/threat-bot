package publisher

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

func epssIncidentBrief(id, date, cve string) BundleBrief {
	return NormalizePublicationMetadata(BundleBrief{
		ID: id, Slug: id, Title: "Acme security advisory", Summary: "A security issue affects Acme Server.",
		Content:     "## Overview\nA security issue affects Acme Server.\n\n## Recommendation\nUpgrade Acme Server to the vendor-fixed release and restrict network access until remediation is complete.\n",
		PublishedAt: date, AffectedVendors: []string{"Acme"}, AffectedProducts: []string{"Acme Server"}, References: []string{"https://example.com/advisory"},
		CVEs: []BundleCVE{{ID: cve, EPSS: 0.1, EPSSPercentile: 0.5, KEVStatus: "false"}},
	})
}

func assertEPSSProjections(t *testing.T, metadata, stix []byte, wantCVEs, wantBriefs map[string]float64) {
	t.Helper()
	meta := decryptCVEMetadata(t, metadata)
	for id, want := range wantCVEs {
		if got := meta.Scores[id].EPSS; got != want {
			t.Fatalf("CVE metadata %s EPSS = %v, want %v", id, got, want)
		}
	}
	var bundle struct {
		Objects []struct {
			Type    string   `json:"type"`
			BriefID string   `json:"x_craftedsignal_brief_id"`
			EPSS    *float64 `json:"x_craftedsignal_epss_max"`
		} `json:"objects"`
	}
	if err := json.Unmarshal(stix, &bundle); err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	for _, object := range bundle.Objects {
		want, ok := wantBriefs[object.BriefID]
		if object.Type != "report" || !ok {
			continue
		}
		if object.EPSS == nil || *object.EPSS != want {
			t.Fatalf("STIX %s EPSS = %v, want %v", object.BriefID, object.EPSS, want)
		}
		seen[object.BriefID] = true
	}
	for id := range wantBriefs {
		if !seen[id] {
			t.Fatalf("STIX report missing for %s", id)
		}
	}
}

// A historical page needing editorial correction must not stop unrelated
// scores, and every copy of a held CVE must retain the same risk data.
func TestEPSSRefreshHoldsInvalidBriefAndRelatedCVEs(t *testing.T) {
	repo, p := newFakeFeedRepo(t)
	p.UseSegmented = true
	makeBrief := epssIncidentBrief
	recent := time.Now().UTC().Add(-24 * time.Hour)
	recentDate, recentMonth := recent.Format(time.RFC3339), recent.Format("2006-01")
	bad := makeBrief("historical-date", "2024-01-03T12:00:00Z", "CVE-2026-1000")
	related := makeBrief("related", recentDate, "CVE-2026-1000")
	related.CVEs = append(related.CVEs, BundleCVE{ID: "CVE-2026-1002", EPSS: 0.1, EPSSPercentile: 0.5, KEVStatus: "false"})
	bridge := makeBrief("unchanged-bridge", recentDate, "CVE-2026-1002")
	bridge.CVEs = append(bridge.CVEs, BundleCVE{ID: "CVE-2026-1003", EPSS: 0.1, EPSSPercentile: 0.5, KEVStatus: "false"})
	tail := makeBrief("transitive-tail", recentDate, "CVE-2026-1003")
	tail.CVEs = append(tail.CVEs, BundleCVE{ID: "CVE-2026-1004", EPSS: 0.1, EPSSPercentile: 0.5, KEVStatus: "false"})
	badSource := makeBrief("invalid-source", recentDate, "CVE-2026-1005")
	badSource.Severity = "rumour"
	badSource.References = nil
	good := makeBrief("unrelated", recentDate, "CVE-2026-1001")
	repo.putSegment(t, "2024-01", bad)
	repo.putSegment(t, recentMonth, related, bridge, tail, badSource, good)
	repo.putJSON(t, manifestPath, &SegmentManifest{Version: "v1", Segments: []SegmentEntry{{Path: "briefs/2024-01.json", BriefCount: 1}, {Path: "briefs/" + recentMonth + ".json", BriefCount: 5}}})
	old := make(map[string][]byte)
	for _, b := range []BundleBrief{bad, related, bridge, tail, badSource, good} {
		page, err := briefToMarkdown(b)
		if err != nil {
			t.Fatal(err)
		}
		repo.files[publicMarkdownPath(b)] = page
		old[b.ID] = append([]byte(nil), page...)
	}
	cache := epssCacheServing(t, "cve,epss,percentile\nCVE-2026-1000,0.9,0.99\nCVE-2026-1001,0.8,0.9\nCVE-2026-1002,0.7,0.8\nCVE-2026-1003,0.1,0.5\nCVE-2026-1004,0.8,0.9\nCVE-2026-1005,0.8,0.9\n")
	if err := p.RefreshEPSS(cache, scraper.NewKEVCatalog(), EPSSRefreshConfig{MinScoreDelta: 0.01}, p.logger); err != nil {
		t.Fatalf("unrelated EPSS update was blocked: %v", err)
	}
	for _, b := range []BundleBrief{bad, badSource} {
		if got := repo.files[publicMarkdownPath(b)]; !bytes.Equal(got, old[b.ID]) {
			t.Fatalf("held CVE page %s changed", b.ID)
		}
	}
	if got := string(repo.files[publicMarkdownPath(good)]); !strings.Contains(got, "epss: 0.8") {
		t.Fatal("unrelated EPSS value not published")
	}
	if got := string(repo.files[publicMarkdownPath(tail)]); !strings.Contains(got, "epss: 0.8") {
		t.Fatal("unrelated CVE on a shared brief did not update")
	}
	for _, b := range []BundleBrief{related, bridge} {
		if got := string(repo.files[publicMarkdownPath(b)]); !strings.Contains(got, "epss: 0.7") {
			t.Fatalf("unheld CVE on shared brief %s did not update", b.ID)
		}
	}
	if got := string(repo.files[publicMarkdownPath(related)]); !strings.Contains(got, "epss: 0.1") {
		t.Fatal("held CVE on the updated shared brief did not retain its score")
	}
	for _, key := range []string{"2024-01", recentMonth} {
		for _, b := range repo.segment(t, key).Briefs {
			for _, cve := range b.CVEs {
				want := 0.1
				switch cve.ID {
				case "CVE-2026-1001", "CVE-2026-1004":
					want = 0.8
				case "CVE-2026-1002":
					want = 0.7
				}
				if got := cve.EPSS; got != want {
					t.Fatalf("%s %s EPSS = %v, want %v", b.ID, cve.ID, got, want)
				}
			}
		}
	}
	assertEPSSProjections(t, repo.files[cveMetadataPath], repo.files["site/static/stix.json"],
		map[string]float64{"CVE-2026-1000": 0.1, "CVE-2026-1001": 0.8, "CVE-2026-1002": 0.7, "CVE-2026-1004": 0.8, "CVE-2026-1005": 0.1},
		map[string]float64{related.ID: 0.7, bridge.ID: 0.7, good.ID: 0.8, tail.ID: 0.8})
}

// Exercise the real storage publisher and journal, including aborting the
// first staged attempt and committing the unaffected risk update.
func TestStorageEPSSRefreshHoldsEditorialFailure(t *testing.T) {
	p, store, db, _ := storagePublisherFixture(t)
	p.UseSegmented = true
	p.publicKey = testPublicKey
	ctx := context.Background()
	bad := epssIncidentBrief("storage-bad", "2024-01-03T12:00:00Z", "CVE-2026-1000")
	recent := time.Now().UTC().Add(-24 * time.Hour)
	good := epssIncidentBrief("storage-good", recent.Format(time.RFC3339), "CVE-2026-1001")
	manifest := &SegmentManifest{Version: "v1"}
	var changes []feedstore.Change
	for _, item := range []struct {
		month string
		brief BundleBrief
	}{{"2024-01", bad}, {recent.Format("2006-01"), good}} {
		env, err := EncryptSegment(&SegmentContent{Briefs: []BundleBrief{item.brief}}, "v1", "2026-01-01T00:00:00Z", p.publicKey)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		path := segmentPath(item.month)
		manifest.Segments = append(manifest.Segments, SegmentEntry{Path: path, BriefCount: 1, Checksum: ComputeChecksum(wire)})
		changes = append(changes, feedstore.Change{Path: "output/" + path, Data: wire, Kind: "encrypted-envelope", MediaType: "application/json"})
		page, err := briefToMarkdown(item.brief)
		if err != nil {
			t.Fatal(err)
		}
		changes = append(changes, feedstore.Change{Path: publicMarkdownPath(item.brief), Data: page, Kind: "public-input", MediaType: "text/markdown"})
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	changes = append(changes, feedstore.Change{Path: manifestPath, Data: raw, Kind: "feed-metadata", MediaType: "application/json"})
	if _, err := store.Commit(ctx, feedstore.Feed, nil, 0, feedstore.Operation{ID: "seed-epss-editorial", PayloadSHA256: strings.Repeat("a", 64)}, nil, changes); err != nil {
		t.Fatal(err)
	}
	before, _, err := store.ReadHead(ctx, feedstore.Feed)
	if err != nil {
		t.Fatal(err)
	}
	_, oldBad, err := store.Resolve(ctx, feedstore.Feed, before.Root, publicMarkdownPath(bad))
	if err != nil {
		t.Fatal(err)
	}
	cache := epssCacheServing(t, "cve,epss,percentile\nCVE-2026-1000,0.9,0.99\nCVE-2026-1001,0.8,0.9\n")
	if err := p.RefreshEPSS(cache, scraper.NewKEVCatalog(), EPSSRefreshConfig{MinScoreDelta: 0.01}, p.logger); err != nil {
		t.Fatal(err)
	}
	after, _, err := store.ReadHead(ctx, feedstore.Feed)
	if err != nil {
		t.Fatal(err)
	}
	if after.Root == before.Root {
		t.Fatal("unrelated update did not advance feed head")
	}
	_, held, err := store.Resolve(ctx, feedstore.Feed, after.Root, publicMarkdownPath(bad))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(held, oldBad) {
		t.Fatal("held public brief changed")
	}
	_, published, err := store.Resolve(ctx, feedstore.Feed, after.Root, publicMarkdownPath(good))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(published), "epss: 0.8") {
		t.Fatal("unrelated score not published")
	}
	_, metadata, err := store.Resolve(ctx, feedstore.Feed, after.Root, cveMetadataPath)
	if err != nil {
		t.Fatal(err)
	}
	_, stix, err := store.Resolve(ctx, feedstore.Feed, after.Root, "site/static/stix.json")
	if err != nil {
		t.Fatal(err)
	}
	assertEPSSProjections(t, metadata, stix,
		map[string]float64{"CVE-2026-1000": 0.1, "CVE-2026-1001": 0.8},
		map[string]float64{good.ID: 0.8})
	if a, err := db.UnresolvedPublicationAttempt("feed"); err != nil || a != nil {
		t.Fatalf("unresolved publication attempt: %+v %v", a, err)
	}
}
