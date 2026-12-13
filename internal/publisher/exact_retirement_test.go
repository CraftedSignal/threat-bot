package publisher

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestExactRetirementChecksWholeRecordInsidePublication(t *testing.T) {
	for _, scenario := range []string{"identical", "hidden-ioc", "different-cve", "pending-update", "unique-history"} {
		t.Run(scenario, func(t *testing.T) {
			repo, p := newFakeFeedRepo(t)
			p.UseSegmented = true
			now := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
			key := SegmentKey(now)
			canonical := BundleBrief{ID: "brief-canon", EventID: "event-canon", Slug: key + "-canon", Title: "Same", PublishedAt: now.Format(time.RFC3339), CVEs: []BundleCVE{{ID: "CVE-2026-1111"}}, IOCs: []BundleIOC{{Type: "domain", Value: "example.invalid"}}}
			dup := canonical
			dup.ID = "brief-dup"
			dup.EventID = "event-dup"
			dup.Slug = key + "-dup"
			if scenario == "hidden-ioc" {
				dup.IOCs = []BundleIOC{{Type: "domain", Value: "different.invalid"}}
			}
			if scenario == "different-cve" {
				dup.CVEs = []BundleCVE{{ID: "CVE-2026-2222"}}
			}
			if scenario == "unique-history" {
				dup.RevisionHistory = []BundleRevision{{Revision: 2, Summary: "Additional source evidence", SourceURLs: []string{"https://example.com/unique"}}}
			}
			repo.putSegment(t, key, canonical, dup)
			repo.files[publicMarkdownPath(canonical)] = []byte("---\nbrief_id: " + canonical.ID + "\n---\n")
			repo.files[publicMarkdownPath(dup)] = []byte("---\nbrief_id: " + dup.ID + "\n---\n")
			repo.putJSON(t, manifestPath, &SegmentManifest{Version: "v1", Segments: []SegmentEntry{{Path: segmentPath(key), BriefCount: 2}}})
			repo.putJSON(t, changelogPath, NewChangelog())
			if scenario == "pending-update" {
				p.pending = []BundleBrief{canonical}
			}
			if err := p.RetireExactBriefInFavourOf(dup.ID, dup.Slug, canonical.ID); err != nil {
				t.Fatal(err)
			}
			err := p.FlushSegmented()
			if scenario == "identical" {
				if err != nil {
					t.Fatal(err)
				}
				if len(repo.segment(t, key).Briefs) != 1 {
					t.Fatal("duplicate retained")
				}
				redirect := "site/static/briefs/" + dup.Slug + "/index.html"
				before := string(repo.files[redirect])
				if err := p.RetireExactBriefInFavourOf(dup.ID, dup.Slug, canonical.ID); err != nil {
					t.Fatal(err)
				}
				if err := p.FlushSegmented(); err != nil {
					t.Fatalf("rerunning committed retirement: %v", err)
				}
				if before == "" || string(repo.files[redirect]) != before {
					t.Fatal("rerun changed existing redirect")
				}
				return
			}
			if err == nil || repo.refUpdates != 0 || len(repo.segment(t, key).Briefs) != 2 {
				t.Fatalf("unsafe retirement: err=%v refUpdates=%d", err, repo.refUpdates)
			}
		})
	}
}

func TestExactRetirementCannotBeOverwrittenOrUseOutbox(t *testing.T) {
	db := outboxTestDB(t)
	_, durable := newFakeFeedRepo(t)
	durable.outbox = db
	if err := durable.RetireExactBriefInFavourOf("duplicate", "duplicate", "canonical"); err == nil {
		t.Fatal("exact retirement accepted durable outbox")
	}
	if len(retirementRows(t, db)) != 0 {
		t.Fatal("refused retirement entered durable outbox")
	}
	for _, exactFirst := range []bool{true, false} {
		_, p := newFakeFeedRepo(t)
		if exactFirst {
			if err := p.RetireExactBriefInFavourOf("duplicate", "duplicate", "canonical"); err != nil {
				t.Fatal(err)
			}
			if err := p.RetireBriefInFavourOf("duplicate", "duplicate", "different"); err == nil {
				t.Fatal("ordinary retirement replaced exact retirement")
			}
		} else {
			if err := p.RetireBriefInFavourOf("duplicate", "duplicate", "canonical"); err != nil {
				t.Fatal(err)
			}
			if err := p.RetireExactBriefInFavourOf("duplicate", "duplicate", "different"); err == nil {
				t.Fatal("exact retirement replaced ordinary retirement")
			}
		}
	}
}

func TestExactRetirementDoesNotEraseUnknownFieldsFromSegment(t *testing.T) {
	repo, p := newFakeFeedRepo(t)
	p.UseSegmented = true
	now := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	key := SegmentKey(now)
	a := BundleBrief{ID: "brief-a", EventID: "a", Slug: key + "-a", Title: "A", PublishedAt: now.Format(time.RFC3339)}
	b := a
	b.ID = "brief-b"
	b.EventID = "b"
	b.Slug = key + "-b"
	payload, err := json.Marshal(SegmentContent{Briefs: []BundleBrief{a, b}})
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err = json.Unmarshal(payload, &object); err != nil {
		t.Fatal(err)
	}
	for _, item := range object["briefs"].([]any) {
		item.(map[string]any)["future_evidence"] = map[string]any{"indicator": "opaque"}
	}
	payload, err = json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := encryptRaw(payload, "v1", now.Format(time.RFC3339), testPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	repo.putJSON(t, "output/"+segmentPath(key), encrypted)
	repo.files[publicMarkdownPath(a)] = []byte("---\nbrief_id: " + a.ID + "\n---\n")
	repo.putJSON(t, manifestPath, &SegmentManifest{Version: "v1", Segments: []SegmentEntry{{Path: segmentPath(key), BriefCount: 2}}})
	repo.putJSON(t, changelogPath, NewChangelog())
	if err := p.RetireExactBriefInFavourOf(b.ID, b.Slug, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err == nil || repo.refUpdates != 0 {
		t.Fatalf("unknown fields could be lost: %v", err)
	}
}

func TestExactRetirementRechecksConcurrentSegmentChange(t *testing.T) {
	repo, p := newFakeFeedRepo(t)
	p.UseSegmented = true
	now := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	key := SegmentKey(now)
	a := BundleBrief{ID: "brief-a", EventID: "a", Slug: key + "-a", Title: "A", PublishedAt: now.Format(time.RFC3339)}
	b := a
	b.ID = "brief-b"
	b.EventID = "b"
	b.Slug = key + "-b"
	repo.putSegment(t, key, a, b)
	repo.files[publicMarkdownPath(a)] = []byte("---\nbrief_id: " + a.ID + "\n---\n")
	repo.files[publicMarkdownPath(b)] = []byte("---\nbrief_id: " + b.ID + "\n---\n")
	repo.putJSON(t, manifestPath, &SegmentManifest{Version: "v1", Segments: []SegmentEntry{{Path: segmentPath(key), BriefCount: 2}}})
	repo.putJSON(t, changelogPath, NewChangelog())
	b.IOCs = []BundleIOC{{Type: "domain", Value: "new-evidence.invalid"}}
	updated, err := EncryptSegment(&SegmentContent{Briefs: []BundleBrief{a, b}}, "v1", now.Format(time.RFC3339), testPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(updated)
	if err != nil {
		t.Fatal(err)
	}
	repo.racePut["output/"+segmentPath(key)] = raw
	if err := p.RetireExactBriefInFavourOf(b.ID, b.Slug, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err == nil || repo.refUpdates != 0 || len(repo.segment(t, key).Briefs) != 2 {
		t.Fatalf("concurrent evidence lost: %v", err)
	}
}

func TestExactRetirementRejectsAbsentBriefWithoutPriorRedirect(t *testing.T) {
	repo, p := newFakeFeedRepo(t)
	p.UseSegmented = true
	now := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	key := SegmentKey(now)
	a := BundleBrief{ID: "brief-a", EventID: "a", Slug: key + "-a", Title: "A", PublishedAt: now.Format(time.RFC3339)}
	repo.putSegment(t, key, a)
	repo.files[publicMarkdownPath(a)] = []byte("---\nbrief_id: " + a.ID + "\n---\n")
	repo.putJSON(t, manifestPath, &SegmentManifest{Version: "v1", Segments: []SegmentEntry{{Path: segmentPath(key), BriefCount: 1}}})
	repo.putJSON(t, changelogPath, NewChangelog())
	if err := p.RetireExactBriefInFavourOf("missing", key+"-missing", a.ID); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err == nil || repo.refUpdates != 0 {
		t.Fatalf("absent unproven retirement succeeded: %v", err)
	}
}

func TestExactRetirementKeepsDistinctCVEsInSTIX(t *testing.T) {
	repo, p := newFakeFeedRepo(t)
	p.UseSegmented = true
	now := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	key := SegmentKey(now)
	a := BundleBrief{ID: "brief-a", EventID: "a", Slug: key + "-a", Title: "First issue", PublishedAt: now.Format(time.RFC3339), CVEs: []BundleCVE{{ID: "CVE-2026-1111"}}, IOCs: []BundleIOC{{Type: "domain", Value: "one.example"}}}
	dup := a
	dup.ID = "brief-dup"
	dup.EventID = "dup"
	dup.Slug = key + "-dup"
	other := BundleBrief{ID: "brief-other", EventID: "other", Slug: key + "-other", Title: "Distinct issue", PublishedAt: now.Format(time.RFC3339), CVEs: []BundleCVE{{ID: "CVE-2026-2222"}}, IOCs: []BundleIOC{{Type: "domain", Value: "two.example"}}}
	repo.putSegment(t, key, a, dup, other)
	repo.files[publicMarkdownPath(a)] = []byte("---\nbrief_id: " + a.ID + "\n---\n")
	repo.files[publicMarkdownPath(dup)] = []byte("---\nbrief_id: " + dup.ID + "\n---\n")
	repo.putJSON(t, manifestPath, &SegmentManifest{Version: "v1", Segments: []SegmentEntry{{Path: segmentPath(key), BriefCount: 3}}})
	repo.putJSON(t, changelogPath, NewChangelog())
	if err := p.RetireExactBriefInFavourOf(dup.ID, dup.Slug, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	var index stixIndex
	if err := json.Unmarshal(repo.files["site/static/stix/index.json"], &index); err != nil {
		t.Fatal(err)
	}
	if index.Rolling.ReportCount != 2 || len(index.Months) != 1 || index.Months[0].ReportCount != 2 || index.Months[0].Month != key {
		t.Fatalf("unexpected STIX index: %+v", index)
	}
	paths := []string{"site/static/stix.json", "site/static/stix/" + key + ".json", "site/static" + index.Rolling.Path, "site/static" + index.Months[0].Path}
	for _, path := range paths {
		var bundle stixBundle
		raw := repo.files[path]
		if err := json.Unmarshal(raw, &bundle); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if err := ValidateSTIX(raw, 2); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		ids := map[string]bool{}
		refs := map[string]bool{}
		for _, object := range bundle.Objects {
			var item struct {
				ID     string `json:"id"`
				Source string `json:"source_ref"`
				Target string `json:"target_ref"`
			}
			if err := json.Unmarshal(object, &item); err != nil {
				t.Fatal(err)
			}
			ids[item.ID] = true
			refs[item.Source] = true
			refs[item.Target] = true
		}
		for _, id := range []string{stixID("report", a.ID), stixID("report", other.ID), stixID("vulnerability", "CVE-2026-1111"), stixID("vulnerability", "CVE-2026-2222")} {
			if !ids[id] {
				t.Fatalf("%s missing %s", path, id)
			}
		}
		retiredReport := stixID("report", dup.ID)
		if ids[retiredReport] || refs[retiredReport] {
			t.Fatalf("%s retained report or relationship for retired brief", path)
		}
		if !refs[stixID("report", a.ID)] || !refs[stixID("report", other.ID)] {
			t.Fatalf("%s missing surviving report relationships", path)
		}
	}
}

func TestExactRetirementRejectsPublicPageDrift(t *testing.T) {
	for _, scenario := range []string{"body", "frontmatter", "history", "wrong identity", "wrong slug", "missing page", "concurrent body"} {
		t.Run(scenario, func(t *testing.T) {
			repo, p := newFakeFeedRepo(t)
			p.UseSegmented = true
			now := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
			key := SegmentKey(now)
			a := BundleBrief{ID: "brief-a", EventID: "a", Slug: key + "-a", Title: "A", PublishedAt: now.Format(time.RFC3339)}
			dup := a
			dup.ID = "brief-dup"
			dup.EventID = "dup"
			dup.Slug = key + "-dup"
			repo.putSegment(t, key, a, dup)
			repo.putJSON(t, manifestPath, &SegmentManifest{Version: "v1", Segments: []SegmentEntry{{Path: segmentPath(key), BriefCount: 2}}})
			repo.putJSON(t, changelogPath, NewChangelog())
			page := func(id, slug string) string {
				return "---\nbrief_id: " + id + "\nslug: " + slug + "\ntitle: Shared\n---\nShared public text.\n"
			}
			repo.files[publicMarkdownPath(a)] = []byte(page(a.ID, a.Slug))
			retiredPage := page(dup.ID, dup.Slug)
			switch scenario {
			case "body":
				retiredPage += "Unique public fact.\n"
			case "frontmatter":
				retiredPage = strings.Replace(retiredPage, "title: Shared", "title: Shared\ntags: [unique]", 1)
			case "history":
				retiredPage = strings.Replace(retiredPage, "title: Shared", "revision_history:\n  - summary: unique public source\ntitle: Shared", 1)
			case "wrong identity":
				retiredPage = page("different", dup.Slug)
			case "wrong slug":
				retiredPage = page(dup.ID, "different-public-path")
			case "concurrent body":
				repo.racePut[publicMarkdownPath(dup)] = []byte(retiredPage + "Unique concurrent fact.\n")
			}
			if scenario != "missing page" {
				repo.files[publicMarkdownPath(dup)] = []byte(retiredPage)
			}
			if err := p.RetireExactBriefInFavourOf(dup.ID, dup.Slug, a.ID); err != nil {
				t.Fatal(err)
			}
			if err := p.Flush(); err == nil || repo.refUpdates != 0 || len(repo.segment(t, key).Briefs) != 2 {
				t.Fatalf("public data could be lost: %v", err)
			}
		})
	}
}
