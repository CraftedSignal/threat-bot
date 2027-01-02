package publisher

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"strings"
	"testing"
	"time"
)

func TestPruneLegacyPreservesPhysicalParts(t *testing.T) {
	m := &SegmentManifest{Segments: []SegmentEntry{{Path: "briefs/2026-12.part-000001.json"}, {Path: "briefs/2026-12.part-000002.json"}, {Path: "briefs/2025.json"}}}
	removed := m.PruneLegacySegments()
	if len(removed) != 1 || removed[0] != "briefs/2025.json" || len(m.Segments) != 2 {
		t.Fatalf("physical parts pruned as legacy: removed=%v kept=%v", removed, m.Segments)
	}
}

func TestSTIXGroupsAllPhysicalPartsByMonth(t *testing.T) {
	p, store, _, _ := storagePublisherFixture(t)
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	manifest := NewSegmentManifest()
	var changes []feedstore.Change
	for i := 1; i <= 2; i++ {
		path := fmt.Sprintf("briefs/2026-12.part-%06d.json", i)
		b := BundleBrief{ID: fmt.Sprintf("part-%d", i), Title: "Part", PublishedAt: "2026-12-11T00:00:00Z"}
		env, e := EncryptSegment(&SegmentContent{Briefs: []BundleBrief{b}}, "1", now.Format(time.RFC3339), p.publicKey)
		if e != nil {
			t.Fatal(e)
		}
		raw, _ := json.Marshal(env)
		manifest.Segments = append(manifest.Segments, SegmentEntry{Path: path, Checksum: ComputeChecksum(raw), BriefCount: 1})
		changes = append(changes, feedstore.Change{Path: "output/" + path, Data: raw, Kind: "encrypted-envelope", MediaType: "application/json"})
	}
	if _, e := store.Commit(context.Background(), feedstore.Feed, nil, 0, feedstore.Operation{ID: "seed-parts", PayloadSHA256: strings.Repeat("a", 64)}, nil, changes); e != nil {
		t.Fatal(e)
	}
	calls := 0
	recent, e := p.forEachSTIXMonth(manifest, now, func(month stixMonth) error {
		calls++
		briefs, e := month.briefs()
		if e != nil || month.name != "2026-12" || month.reports != 2 || len(briefs) != 2 {
			t.Fatalf("month=%+v briefs=%d err=%v", month, len(briefs), e)
		}
		return nil
	})
	if e != nil || calls != 1 || len(recent) != 2 {
		t.Fatalf("calls=%d recent=%d err=%v", calls, len(recent), e)
	}
}

func TestPhysicalPartitionEncryptedWireBoundary(t *testing.T) {
	p, _, _, _ := storagePublisherFixture(t)
	now := "2026-12-12T00:00:00Z"
	content := &SegmentContent{Briefs: []BundleBrief{{ID: "a", Content: strings.Repeat("a", 1500)}, {ID: "b", Content: strings.Repeat("b", 1500)}}, Digests: []BundleDigest{{ID: "digest"}}}
	full, _ := EncryptSegment(content, "1", now, p.publicKey)
	raw, _ := json.Marshal(full)
	for _, limit := range []int{len(raw), len(raw) - 1, 2500} {
		seen := map[string]bool{}
		parts := 0
		digests := 0
		err := partitionEncryptedSegment(content, "1", now, p.publicKey, limit, func(c *SegmentContent, env *BundleManifest) error {
			wire, _ := json.Marshal(env)
			if len(wire) > limit {
				t.Fatalf("wire=%d limit=%d", len(wire), limit)
			}
			decoded, e := DecryptSegment(env, p.publicKey)
			if e != nil {
				return e
			}
			parts++
			digests += len(decoded.Digests)
			for _, b := range decoded.Briefs {
				if seen[b.ID] {
					t.Fatalf("duplicate %s", b.ID)
				}
				seen[b.ID] = true
			}
			return nil
		})
		if err != nil || len(seen) != 2 || digests != 1 {
			t.Fatalf("limit=%d seen=%v digests=%d err=%v", limit, seen, digests, err)
		}
		if limit == len(raw) && parts != 1 {
			t.Fatalf("exact envelope boundary split into %d", parts)
		}
		if limit < len(raw) && parts < 2 {
			t.Fatalf("overflow envelope unsplit")
		}
	}
	called := false
	if err := partitionEncryptedSegment(content, "1", now, p.publicKey, 100, func(*SegmentContent, *BundleManifest) error { called = true; return nil }); err == nil || called {
		t.Fatalf("unsplittable accepted/callback=%v err=%v", called, err)
	}
}

func TestStorageLargeMonthPartitionsCompleteAndRetiresPhysicalOwner(t *testing.T) {
	p, s, _, _ := storagePublisherFixture(t)
	ctx := context.Background()
	content := &SegmentContent{Briefs: []BundleBrief{
		{ID: "large-a", Slug: "large-a", Title: "Vendor CVE-2025-1234", PublishedAt: "2025-12-01T00:00:00Z", Content: strings.Repeat("a", 20<<20)},
		{ID: "large-b", Slug: "large-b", Title: "Vendor CVE-2025-5678", PublishedAt: "2025-12-02T00:00:00Z", Content: strings.Repeat("b", 20<<20)},
	}, Digests: []BundleDigest{{ID: "large-digest", Period: "2025-12-03", PublishedAt: "2025-12-03T00:00:00Z"}}}
	p.pending = content.Briefs
	p.pendingDigests = content.Digests
	p.UseSegmented = true
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	m, _, err := p.fetchManifest()
	if err != nil {
		t.Fatal(err)
	}
	content = nil
	h, _, err := s.ReadHead(ctx, feedstore.Feed)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	digests := 0
	if len(m.Segments) < 2 {
		t.Fatalf("oversized month was not partitioned: %v", m.Segments)
	}
	oldEntries := map[string]feedstore.Entry{}
	for _, seg := range m.Segments {
		if !strings.Contains(seg.Path, ".part-") {
			t.Fatalf("non-part path %s", seg.Path)
		}
		e, wire, err := s.Resolve(ctx, feedstore.Feed, h.Root, "output/"+seg.Path)
		if err != nil {
			t.Fatal(err)
		}
		oldEntries[seg.Path] = e
		if len(wire) > 50<<20 {
			t.Fatalf("oversize encrypted wire %d", len(wire))
		}
		c, err := decodeSegment(wire, p.publicKey)
		if err != nil {
			t.Fatal(err)
		}
		digests += len(c.Digests)
		for _, b := range c.Briefs {
			if seen[b.ID] {
				t.Fatalf("duplicate %s", b.ID)
			}
			seen[b.ID] = true
			if len(m.BriefLocations[b.ID]) != 1 || segmentPath(m.BriefLocations[b.ID][0]) != seg.Path {
				t.Fatalf("wrong physical owner %s", b.ID)
			}
		}
	}
	if len(seen) != 2 || digests != 1 {
		t.Fatalf("incomplete split briefs=%v digests=%d", seen, digests)
	}
	p.UseSegmented = true
	p.pendingRetirements = map[string]string{"large-a": "large-a"}
	if err = p.Flush(); err != nil {
		t.Fatal(err)
	}
	next, _, _ := s.ReadHead(ctx, feedstore.Feed)
	for _, seg := range m.Segments {
		if _, _, err = s.Resolve(ctx, feedstore.Feed, h.Root, "output/"+seg.Path); err != nil {
			t.Fatal("old immutable root lost", err)
		}
	}
	current, _, err := p.fetchManifest()
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, seg := range current.Segments {
		c, _, e := p.fetchManifestSegment(seg)
		if e != nil {
			t.Fatal(e)
		}
		for _, b := range c.Briefs {
			if b.ID == "large-a" {
				t.Fatal("retired physical owner survived")
			}
			total++
		}
		if len(c.Briefs) > 0 {
			e, err := s.Lookup(ctx, feedstore.Feed, next.Root, "output/"+seg.Path)
			if err != nil || e != oldEntries[seg.Path] {
				t.Fatal("untouched part ciphertext changed")
			}
		}
	}
	if total != 1 {
		t.Fatalf("retirement lost history: %d", total)
	}
}

func TestStorageUnsplittableItemRetainsHeadAndOutbox(t *testing.T) {
	p, s, db, _ := storagePublisherFixture(t)
	p.UseSegmented = true
	brief := BundleBrief{ID: "unsplittable", Slug: "unsplittable", Title: "Oversized advisory", PublishedAt: "2026-02-20T10:00:00Z", Content: strings.Repeat("x", 40<<20)}
	frozen, err := json.Marshal(brief)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.persistOutbox(brief.ID, storage.OutboxKindBrief, string(frozen)); err != nil {
		t.Fatal(err)
	}
	p.pending = []BundleBrief{brief}
	if err := p.Flush(); err == nil {
		t.Fatal("unsplittable brief committed")
	}
	if _, _, err := s.ReadHead(context.Background(), feedstore.Feed); !errors.Is(err, feedstore.ErrNotFound) {
		t.Fatalf("head advanced %v", err)
	}
	rows, err := db.ListPublishOutbox()
	if err != nil || len(rows) != 1 || len(p.pending) != 1 {
		t.Fatalf("work lost rows=%d pending=%d err=%v", len(rows), len(p.pending), err)
	}
}

func TestPhysicalEnvelopeExactly50MiBAndOneBlockOver(t *testing.T) {
	p, _, _, _ := storagePublisherFixture(t)
	now := "2026-12-12T00:00:00Z"
	version := "1"
	content := &SegmentContent{Briefs: []BundleBrief{{ID: "boundary"}}}
	plain, _ := json.Marshal(content)
	env, _ := EncryptSegment(content, version, now, p.publicKey)
	wire, _ := json.Marshal(env)
	overhead := len(wire) - base64.StdEncoding.EncodedLen(len(plain)+28)
	for (feedstore.MaxArtifact-overhead)%4 != 0 {
		version += "v"
		overhead++
	}
	targetPlain := (feedstore.MaxArtifact-overhead)/4*3 - 28
	content.Briefs[0].Content = strings.Repeat("x", targetPlain-len(plain))
	calls := 0
	err := partitionEncryptedSegment(content, version, now, p.publicKey, feedstore.MaxArtifact, func(c *SegmentContent, env *BundleManifest) error {
		wire, _ := json.Marshal(env)
		if len(wire) != feedstore.MaxArtifact {
			t.Fatalf("boundary serialized=%d want=%d", len(wire), feedstore.MaxArtifact)
		}
		calls++
		return nil
	})
	if err != nil || calls != 1 {
		t.Fatalf("exact50MiB rejected: calls=%d err=%v", calls, err)
	}
	content.Briefs[0].Content += "xxx"
	if err = partitionEncryptedSegment(content, version, now, p.publicKey, feedstore.MaxArtifact, func(*SegmentContent, *BundleManifest) error { t.Fatal("over-cap item emitted"); return nil }); err == nil {
		t.Fatal("50MiB plus base64 block accepted")
	}
}

func TestLegacyYearMigrationKeepsPhysicalMonthlyOwnership(t *testing.T) {
	repo, p := newFakeFeedRepo(t)
	p.UseSegmented = true
	a := BundleBrief{ID: "part-a", Slug: "part-a", Title: "Advisory", PublishedAt: "2025-12-01T00:00:00Z"}
	b := BundleBrief{ID: "year-only-b", Slug: "year-only-b", Title: "Advisory", PublishedAt: "2025-12-02T00:00:00Z"}
	repo.putSegment(t, "2025", a, b)
	repo.putSegment(t, "2025-12.part-000001", a)
	repo.putJSON(t, manifestPath, &SegmentManifest{Version: "1", Segments: []SegmentEntry{{Path: "briefs/2025.json", BriefCount: 2}, {Path: "briefs/2025-12.part-000001.json", BriefCount: 1}}})
	if err := p.Publish(outboxBriefYAML("new-advisory", "New advisory")); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	m := repo.manifest(t)
	found := false
	for _, entry := range m.Segments {
		if entry.Path == "briefs/2025.json" || entry.Path == "briefs/2025-12.json" {
			t.Fatalf("legacy/ambiguous ownership selected: %s", entry.Path)
		}
		if entry.Path == "briefs/2025-12.part-000001.json" {
			found = true
			if entry.BriefCount != 2 {
				t.Fatalf("lost migrated records: %+v", entry)
			}
		}
	}
	if !found {
		t.Fatal("physical monthly ownership was dropped during legacy migration")
	}
	if _, ok := repo.files["output/briefs/2025.json"]; ok {
		t.Fatal("retired yearly file can reenter maintenance selection")
	}
	content := repo.segment(t, "2025-12.part-000001")
	if len(content.Briefs) != 2 {
		t.Fatalf("migration lost history %d", len(content.Briefs))
	}
}
