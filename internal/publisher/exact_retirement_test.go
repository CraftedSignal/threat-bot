package publisher

import (
	"encoding/json"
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
