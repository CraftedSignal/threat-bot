package publisher

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRetirementRedirectRefusesUnsafeOrUnavailableTarget(t *testing.T) {
	for _, scenario := range []string{"missing target", "wrong owner", "unsafe slug", "conflicting redirect"} {
		t.Run(scenario, func(t *testing.T) {
			repo, p := newFakeFeedRepo(t)
			p.UseSegmented = true
			now := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
			key := SegmentKey(now)
			canonical := BundleBrief{ID: "brief-canon", EventID: "brief-canon", Slug: key + "-canon", Title: "Canon", PublishedAt: now.Format(time.RFC3339)}
			duplicate := BundleBrief{ID: "brief-dup", EventID: "brief-dup", Slug: key + "-dup", Title: "Dup", PublishedAt: now.Format(time.RFC3339)}
			if scenario == "unsafe slug" {
				duplicate.Slug = "../escape"
			}
			repo.putSegment(t, key, canonical, duplicate)
			repo.putJSON(t, manifestPath, &SegmentManifest{Version: "v1", Segments: []SegmentEntry{{Path: segmentPath(key), BriefCount: 2}}})
			repo.putJSON(t, changelogPath, NewChangelog())
			if scenario != "missing target" {
				owner := canonical.ID
				if scenario == "wrong owner" {
					owner = "other"
				}
				repo.files[publicMarkdownPath(canonical)] = []byte("---\nbrief_id: " + owner + "\n---\n")
			}
			if scenario == "conflicting redirect" {
				repo.files["site/static/briefs/"+duplicate.Slug+"/index.html"] = []byte("unrelated existing page")
			}
			if err := p.RetireBriefInFavourOf(duplicate.ID, duplicate.Slug, canonical.ID); err != nil {
				t.Fatal(err)
			}
			if err := p.FlushSegmented(); err == nil {
				t.Fatal("unsafe retirement unexpectedly committed")
			}
			if len(repo.segment(t, key).Briefs) != 2 {
				t.Fatal("unsafe retirement changed segment")
			}
			if repo.refUpdates != 0 {
				t.Fatal("unsafe retirement changed repository ref")
			}
		})
	}
}

func TestRetirementRejectsSelfCanonical(t *testing.T) {
	_, p := newFakeFeedRepo(t)
	if err := p.RetireBriefInFavourOf("brief-x", "x", "brief-x"); err == nil || !strings.Contains(err.Error(), "itself") {
		t.Fatalf("self retirement accepted: %v", err)
	}
}

func TestRetiredURLIsReservedAgainstFuturePublication(t *testing.T) {
	repo, p := newFakeFeedRepo(t)
	p.UseSegmented = true
	now := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	key := SegmentKey(now)
	canonical := BundleBrief{ID: "brief-canon", EventID: "brief-canon", Slug: key + "-canon", Title: "Canon", PublishedAt: now.Format(time.RFC3339)}
	duplicate := BundleBrief{ID: "brief-dup", EventID: "brief-dup", Slug: key + "-dup", Title: "Dup", PublishedAt: now.Format(time.RFC3339)}
	repo.putSegment(t, key, canonical, duplicate)
	repo.files[publicMarkdownPath(canonical)] = []byte("---\nbrief_id: " + canonical.ID + "\n---\n")
	repo.putJSON(t, manifestPath, &SegmentManifest{Version: "v1", Segments: []SegmentEntry{{Path: segmentPath(key), BriefCount: 2}}})
	repo.putJSON(t, changelogPath, NewChangelog())
	if err := p.RetireBriefInFavourOf(duplicate.ID, duplicate.Slug, canonical.ID); err != nil {
		t.Fatal(err)
	}
	if err := p.FlushSegmented(); err != nil {
		t.Fatal(err)
	}
	redirectPath := "site/static/briefs/" + duplicate.Slug + "/index.html"
	before := string(repo.files[redirectPath])
	for i := 0; i < 1001; i++ {
		repo.files[fmt.Sprintf("site/static/briefs/retired-%d/index.html", i)] = []byte("redirect")
	}
	fresh := BundleBrief{ID: "brief-new", EventID: "brief-new", Slug: duplicate.Slug, Title: "New", Summary: "A vendor advisory requires review.", Content: "A vendor advisory requires administrator review.", Severity: "high", References: []string{"https://example.com/advisory"}, PublishedAt: now.Format(time.RFC3339)}
	p.pending = []BundleBrief{fresh}
	if err := p.FlushSegmented(); err != nil {
		t.Fatal(err)
	}
	for _, b := range repo.segment(t, key).Briefs {
		if b.ID == fresh.ID && b.Slug == duplicate.Slug {
			t.Fatal("new brief reused a redirect's slug")
		}
	}
	if _, ok := repo.files[publicMarkdownPath(duplicate)]; ok {
		t.Fatal("new Markdown shadows the old redirect")
	}
	if before == "" || string(repo.files[redirectPath]) != before {
		t.Fatal("redirect was lost")
	}
}
