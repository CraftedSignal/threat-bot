package publisher

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// releaseWorld is a feed repository, its bucket and the publisher that
// releases into both.
type releaseWorld struct {
	t    *testing.T
	repo *fakeFeedRepo
	gcs  *fakeGCS
	p    *Publisher
}

func newReleaseWorld(t *testing.T, now time.Time) *releaseWorld {
	t.Helper()
	repo, p := newFakeFeedRepo(t)
	w := &releaseWorld{t: t, repo: repo, gcs: &fakeGCS{objects: map[string]*fakeGCSObject{}}, p: p}
	p.settings.ObjectBucket = pruneBucket
	p.objectClient = &http.Client{Transport: objectTransport(w.gcs.roundTrip)}
	p.manualAt = now
	return w
}

func releaseBrief(id string, published time.Time) BundleBrief {
	return BundleBrief{ID: id, EventID: "event-" + id, Slug: "slug-" + id, Title: "Title of " + id, Content: "Content of " + id,
		Severity: "high", PublishedAt: published.UTC().Format(time.RFC3339), CVEs: []BundleCVE{{ID: "CVE-2026-" + id}}}
}

func (w *releaseWorld) release(briefs ...BundleBrief) error {
	w.p.pending = append(w.p.pending, briefs...)
	return w.p.FlushSegmented()
}

func (w *releaseWorld) mustRelease(briefs ...BundleBrief) {
	w.t.Helper()
	if err := w.release(briefs...); err != nil {
		w.t.Fatal(err)
	}
}

// object returns the name of the bucket object that path points to, or "".
func (w *releaseWorld) object(path string) string {
	w.t.Helper()
	raw, ok := w.repo.files[path]
	if !ok {
		w.t.Fatalf("%s is not published", path)
	}
	var ref ObjectReference
	if json.Unmarshal(raw, &ref) != nil || ref.URL == "" {
		return ""
	}
	return strings.TrimPrefix(ref.URL, "https://storage.googleapis.com/"+pruneBucket+"/")
}

// payload returns the bytes behind path, whether they are in Git or in the bucket.
func (w *releaseWorld) payload(path string) []byte {
	w.t.Helper()
	name := w.object(path)
	if name == "" {
		return w.repo.files[path]
	}
	o, ok := w.gcs.objects[name]
	if !ok {
		w.t.Fatalf("%s points to a missing object", path)
	}
	return o.data
}

func (w *releaseWorld) part(key string) *SegmentContent {
	w.t.Helper()
	content, err := decodeSegment(w.payload("output/"+segmentPath(key)), testPublicKey)
	if err != nil {
		w.t.Fatal(err)
	}
	return content
}

// transfers counts the downloads and uploads of one object.
func (w *releaseWorld) transfers(name string) (downloads, uploads int) {
	for _, request := range w.gcs.requests {
		if request == "GET /"+pruneBucket+"/"+name {
			downloads++
		}
		if strings.HasPrefix(request, "POST ") && strings.Contains(request, "name="+url.QueryEscape(name)) {
			uploads++
		}
	}
	return downloads, uploads
}

func (w *releaseWorld) downloads() int {
	n := 0
	for _, request := range w.gcs.requests {
		if strings.HasPrefix(request, "GET /"+pruneBucket+"/") {
			n++
		}
	}
	return n
}

// public returns everything a reader of the feed can see, without the random
// bytes of the encryption, and checks that every reference fits its target.
func (w *releaseWorld) public() map[string]string {
	w.t.Helper()
	seen := make(map[string]string, len(w.repo.files))
	for path := range w.repo.files {
		switch {
		case path == manifestPath:
			manifest := w.repo.manifest(w.t)
			for i, entry := range manifest.Segments {
				if got := ComputeChecksum(w.payload("output/" + entry.Path)); got != strings.TrimPrefix(entry.Checksum, "sha256:") {
					w.t.Fatalf("manifest names other bytes for %s", entry.Path)
				}
				manifest.Segments[i].Checksum = ""
			}
			raw, err := json.Marshal(manifest)
			if err != nil {
				w.t.Fatal(err)
			}
			seen[path] = string(raw)
		case path == changelogPath:
			var changelog Changelog
			if err := json.Unmarshal(w.repo.files[path], &changelog); err != nil {
				w.t.Fatal(err)
			}
			seen[path] = fmt.Sprint(len(changelog.Entries), changelog.Entries[len(changelog.Entries)-1].Changes)
		case strings.HasPrefix(path, "output/briefs/"):
			raw, err := json.Marshal(w.part(physicalSegmentKey(strings.TrimPrefix(path, "output/"))))
			if err != nil {
				w.t.Fatal(err)
			}
			seen[path] = string(raw)
		default:
			seen[path] = string(w.payload(path))
		}
	}
	if raw, ok := seen["site/static/stix/index.json"]; ok {
		var index stixIndex
		if err := json.Unmarshal([]byte(raw), &index); err != nil {
			w.t.Fatal(err)
		}
		for _, entry := range append([]stixIndexEntry{index.Rolling}, index.Months...) {
			alias := "site/static/stix.json"
			if entry.Month != "" {
				alias = "site/static/stix/" + entry.Month + ".json"
			}
			assertImmutableSTIXIndexArtifact(w.t, &fakeFeedRepo{files: map[string][]byte{"site/static" + entry.Path: []byte(seen["site/static"+entry.Path])}},
				entry.Month, entry.Path, entry.Checksum, entry.SizeBytes, entry.ReportCount)
			if seen[alias] != seen["site/static"+entry.Path] || entry.Generated != index.Generated {
				w.t.Fatalf("%s does not match its index entry %+v", alias, entry)
			}
		}
	}
	return seen
}

// A release used to read every part of the feed and to build every STIX month
// again, whatever it changed.
func TestReleaseReadsOnlyWhatChanged(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	w := newReleaseWorld(t, now)
	w.mustRelease(
		releaseBrief("june", time.Date(2026, 6, 3, 0, 0, 0, 0, time.UTC)),
		releaseBrief("october", time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)),
		releaseBrief("november", time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)),
		releaseBrief("december", now.Add(-time.Hour)),
	)
	// Only what was read from published bytes counts as known. The June part was
	// written and is too old for the STIX files, so the next release reads it.
	w.mustRelease(releaseBrief("another", now.Add(-time.Minute)))
	untouched := map[string]string{}
	for _, path := range []string{"output/briefs/2026-06.json", "output/briefs/2026-10.json", "site/static/stix/2026-10.json", "site/static/stix/2026-11.json"} {
		untouched[path] = w.object(path)
	}
	november := w.object("output/briefs/2026-11.json")
	before := w.object("output/briefs/2026-12.json")

	w.gcs.requests = nil
	w.p.manualAt = now.Add(10 * time.Minute)
	w.mustRelease(releaseBrief("second", now))

	for path, name := range untouched {
		if downloads, uploads := w.transfers(name); downloads+uploads != 0 {
			t.Errorf("%s did not change but was downloaded %d and uploaded %d times", path, downloads, uploads)
		}
	}
	// The last 30 days reach into November, and the brief is merged into December.
	for what, name := range map[string]string{"the November part": november, "the December part before the release": before} {
		if downloads, _ := w.transfers(name); downloads != 1 {
			t.Errorf("%s was downloaded %d times, want once", what, downloads)
		}
	}
	// Every upload is verified once. The new part is also the source of the STIX files.
	for path, want := range map[string]int{"output/briefs/2026-12.json": 2, "site/static/stix/2026-12.json": 1, "site/static/stix.json": 1} {
		if downloads, uploads := w.transfers(w.object(path)); downloads != want || uploads != 1 {
			t.Errorf("%s was downloaded %d times and uploaded %d times, want %d and 1", path, downloads, uploads, want)
		}
	}
	var index stixIndex
	if err := json.Unmarshal([]byte(w.public()["site/static/stix/index.json"]), &index); err != nil {
		t.Fatal(err)
	}
	reports := map[string]int{"": index.Rolling.ReportCount}
	for _, entry := range index.Months {
		reports[entry.Month] = entry.ReportCount
	}
	if want := map[string]int{"": 4, "2026-12": 3, "2026-11": 1, "2026-10": 1}; !reflect.DeepEqual(reports, want) {
		t.Errorf("STIX index counts %v reports, want %v", reports, want)
	}
}

// Whatever happens to the feed, a publisher that remembers must publish exactly
// what one that reads everything would.
func TestReleaseFromMemoryEqualsReleaseFromScratch(t *testing.T) {
	now := time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC)
	remembers, forgets := newReleaseWorld(t, now), newReleaseWorld(t, now)
	worlds := []*releaseWorld{remembers, forgets}
	for _, w := range worlds {
		w.p.partLimit = 4000 // a month with more than about five briefs is split
	}
	random := rand.New(rand.NewPCG(7, 11))
	published := map[string]BundleBrief{}
	pick := func() (BundleBrief, bool) {
		ids := slices.Sorted(maps.Keys(published))
		if len(ids) == 0 {
			return BundleBrief{}, false
		}
		return published[ids[random.IntN(len(ids))]], true
	}
	happened := map[string]int{}
	downloads := []int{0, 0}
	for step := range 120 {
		now = now.Add(time.Duration(random.IntN(40)) * time.Hour)
		id := fmt.Sprintf("%04d", step)
		var briefs []BundleBrief
		what, repair := "new brief", func() {}
		chosen, any := pick()
		switch dice := random.IntN(21); {
		case dice < 10 || !any:
			brief := releaseBrief(id, now.Add(-time.Duration(random.IntN(100*24))*time.Hour))
			if dice == 0 && any {
				what, brief.Slug = "new brief with a taken slug", chosen.Slug
			} else {
				published[id] = brief
			}
			briefs = append(briefs, brief)
		case dice < 14:
			what = "update"
			chosen.Title += " again"
			published[chosen.ID] = chosen
			briefs = append(briefs, chosen)
		case dice < 16:
			what = "retirement"
			delete(published, chosen.ID)
			for _, w := range worlds {
				if err := w.p.RetireBrief(chosen.ID, chosen.Slug); err != nil {
					t.Fatal(err)
				}
			}
		default:
			// Another writer changes the month of the chosen brief, and the
			// release adds a brief to a different one.
			key := remembers.repo.manifest(t).BriefLocations[chosen.ID][0]
			original := remembers.part(key)
			changed := &SegmentContent{Briefs: slices.Clone(original.Briefs), Digests: original.Digests}
			theirs := releaseBrief("x"+id, mustParseTime(t, chosen.PublishedAt))
			briefs = append(briefs, releaseBrief(id, now))
			published[id] = briefs[0]
			switch dice {
			case 16:
				what = "foreign brief"
				changed.Briefs = append(changed.Briefs, theirs)
				published[theirs.ID] = theirs
			case 17:
				what = "foreign edit"
				changed.Briefs[0].Content += " edited"
			case 18:
				what = "foreign brief with the slug of the release"
				theirs.Slug = briefs[0].Slug
				changed.Briefs = append(changed.Briefs, theirs)
				published[theirs.ID] = theirs
			case 19:
				what = "foreign duplicate"
				other, _ := pick()
				other.PublishedAt = chosen.PublishedAt
				changed.Briefs = append(changed.Briefs, other)
				delete(published, id)
				repair = func() { putPart(t, worlds, key, original) }
			case 20:
				what = "manifest that names other bytes"
				delete(published, id)
				repair = func() { putPart(t, worlds, key, original) }
			}
			if dice < 20 {
				putPart(t, worlds, key, changed)
			} else {
				for _, w := range worlds {
					manifest := w.repo.manifest(t)
					for i, entry := range manifest.Segments {
						if entry.Path == segmentPath(key) {
							manifest.Segments[i].Checksum = strings.Repeat("0", 64)
						}
					}
					w.repo.putJSON(t, manifestPath, &manifest)
				}
			}
		}
		happened[what]++

		forgets.p.known = releaseMemory{}
		var results []string
		for i, w := range worlds {
			w.gcs.requests = nil
			w.p.manualAt = now
			results = append(results, fmt.Sprint(w.release(briefs...)))
			downloads[i] += w.downloads()
			w.p.pending, w.p.pendingRetirements = nil, nil
		}
		if results[0] != results[1] {
			t.Fatalf("step %d, %s: with memory %s, from scratch %s", step, what, results[0], results[1])
		}
		if results[0] != "<nil>" {
			happened["failed release"]++
			// A failed release may not teach the publisher anything wrong.
			repair()
			continue
		}
		if strings.Contains(string(remembers.repo.files[manifestPath]), ".part-") {
			happened["split month"]++
		}
		got, want := remembers.public(), forgets.public()
		for path := range want {
			if got[path] != want[path] {
				t.Fatalf("step %d, %s: %s differs\nwith memory:  %.600s\nfrom scratch: %.600s", step, what, path, got[path], want[path])
			}
		}
		if len(got) != len(want) {
			t.Fatalf("step %d, %s: %d files with memory, %d from scratch", step, what, len(got), len(want))
		}
		fromMemory, err := remembers.p.PublishedBriefs()
		if err != nil {
			t.Fatal(err)
		}
		forgets.p.known = releaseMemory{}
		if fromScratch, err := forgets.p.PublishedBriefs(); err != nil || !reflect.DeepEqual(fromMemory, fromScratch) {
			t.Fatalf("step %d, %s: published briefs differ (%v)", step, what, err)
		}
	}
	for _, what := range []string{"new brief", "new brief with a taken slug", "update", "retirement", "foreign brief", "foreign edit", "foreign brief with the slug of the release", "foreign duplicate", "manifest that names other bytes", "failed release", "split month"} {
		if happened[what] == 0 {
			t.Errorf("the sequence never had: %s", what)
		}
	}
	if downloads[0]*3 > downloads[1]*2 {
		t.Errorf("%d downloads with memory, %d from scratch: the memory was hardly used", downloads[0], downloads[1])
	}
}

// A known part is not downloaded, but the release still depends on it.
func TestReleaseNoticesAConcurrentChangeOfAnUnreadPart(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	w := newReleaseWorld(t, now)
	w.mustRelease(releaseBrief("june", time.Date(2026, 6, 3, 0, 0, 0, 0, time.UTC)))
	w.mustRelease(releaseBrief("december", now.Add(-time.Hour)))
	june := w.object("output/briefs/2026-06.json")
	w.gcs.requests = nil
	w.mustRelease(releaseBrief("another", now.Add(-time.Minute)))
	if downloads, _ := w.transfers(june); downloads != 0 {
		t.Fatal("the June part is not known, so this test shows nothing")
	}
	before := w.repo.refUpdates
	changed := w.part("2026-06")
	changed.Briefs[0].Slug = "slug-second"
	w.repo.racePut["output/briefs/2026-06.json"] = encryptedPart(t, changed)

	err := w.release(releaseBrief("second", now))
	if err == nil || !strings.Contains(err.Error(), "manifest checksum mismatch for briefs/2026-06.json") {
		t.Fatalf("release error = %v, want the changed part to be read", err)
	}
	if w.repo.refUpdates != before {
		t.Fatal("the release was published on top of a part it had not seen")
	}
}

// A month that outgrows one file is split, and its old file goes away in the
// same release. Later steps of that release must not stumble over the old file.
func TestReleaseSplitsAMonthThatOutgrowsOneFile(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	w := newReleaseWorld(t, now)
	w.p.partLimit = 4000
	want := map[string]bool{}
	for i := range 12 {
		id := fmt.Sprintf("%02d", i)
		want[id] = true
		w.mustRelease(releaseBrief(id, now.Add(-time.Duration(i)*time.Hour)))
	}
	parts, got := 0, map[string]bool{}
	for _, entry := range w.repo.manifest(t).Segments {
		parts++
		for _, brief := range w.part(physicalSegmentKey(entry.Path)).Briefs {
			if got[brief.ID] {
				t.Errorf("brief %s is in two parts", brief.ID)
			}
			got[brief.ID] = true
		}
	}
	if parts < 2 || !reflect.DeepEqual(got, want) {
		t.Fatalf("%d parts hold the briefs %v, want several parts with %v", parts, got, want)
	}
	if _, exists := w.repo.files["output/briefs/2026-12.json"]; exists {
		t.Error("the file of the whole month is still there")
	}
	if reports := countSTIXReports(t, w.payload("site/static/stix/2026-12.json")); reports != len(want) {
		t.Errorf("the STIX file of the month has %d reports, want %d", reports, len(want))
	}
	w.public()
}

// A release does not download a known part, but it must not publish a manifest
// that names a part the bucket has lost or holds only in pieces.
func TestReleaseFailsWhenTheBucketLostAPart(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for _, key := range []string{"2026-06", "2026-10"} {
		for damage, do := range map[string]func(*releaseWorld, string){
			"lost":      func(w *releaseWorld, name string) { delete(w.gcs.objects, name) },
			"cut short": func(w *releaseWorld, name string) { w.gcs.objects[name].data = w.gcs.objects[name].data[:20] },
		} {
			t.Run(key+" "+damage, func(t *testing.T) {
				w := newReleaseWorld(t, now)
				w.mustRelease(releaseBrief("june", time.Date(2026, 6, 3, 0, 0, 0, 0, time.UTC)), releaseBrief("october", time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)))
				w.mustRelease(releaseBrief("december", now.Add(-time.Hour)))
				before := w.repo.refUpdates
				do(w, w.object("output/briefs/"+key+".json"))
				if err := w.release(releaseBrief("second", now)); err == nil || !strings.Contains(err.Error(), "feed object") || w.repo.refUpdates != before {
					t.Fatalf("release error = %v, %d releases published", err, w.repo.refUpdates-before)
				}
			})
		}
	}
}

// The index must never name a file that the bucket has lost.
func TestReleaseStoresALostSTIXFileAgain(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	w := newReleaseWorld(t, now)
	w.mustRelease(releaseBrief("october", time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)), releaseBrief("december", now.Add(-time.Hour)))
	lost := w.object("site/static/stix/2026-10.json")
	delete(w.gcs.objects, lost)
	w.mustRelease(releaseBrief("second", now))
	if !w.gcs.exists(lost) {
		t.Fatal("the lost STIX file of October was not stored again")
	}
	w.public()
}

// A file at the path of a STIX release that is not that release stays a
// collision, also when its object is gone.
func TestReleaseRefusesAForeignPointerAtASTIXPath(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	w := newReleaseWorld(t, now)
	w.mustRelease(releaseBrief("october", time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)))
	var index stixIndex
	if err := json.Unmarshal(w.repo.files["site/static/stix/index.json"], &index); err != nil {
		t.Fatal(err)
	}
	foreign := strings.Repeat("0", 64)
	w.repo.putJSON(t, "site/static"+index.Months[0].Path, &ObjectReference{Type: "craftedsignal.feed-object", Version: 1,
		URL: "https://storage.googleapis.com/" + pruneBucket + "/" + prunePrefix + "/" + foreign + ".json", SHA256: foreign, Size: 10})
	w.repo.head += "'"
	if err := w.release(releaseBrief("second", now)); err == nil || !strings.Contains(err.Error(), "immutable STIX path collision") {
		t.Fatalf("release error = %v, want a collision", err)
	}
}

func encryptedPart(t *testing.T, content *SegmentContent) []byte {
	t.Helper()
	sealed, err := EncryptSegment(content, "v1", "2026-12-20T00:00:00Z", testPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(sealed)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// putPart publishes a part the way another writer would, in every world.
func putPart(t *testing.T, worlds []*releaseWorld, key string, content *SegmentContent) {
	t.Helper()
	raw := encryptedPart(t, content)
	for _, w := range worlds {
		manifest := w.repo.manifest(t)
		for i, entry := range manifest.Segments {
			if entry.Path == segmentPath(key) {
				manifest.Segments[i].Checksum, manifest.Segments[i].BriefCount = ComputeChecksum(raw), len(content.Briefs)
			}
		}
		for _, brief := range content.Briefs {
			manifest.BriefLocations[brief.ID] = []string{key}
		}
		w.repo.files["output/"+segmentPath(key)] = raw
		w.repo.putJSON(t, manifestPath, &manifest)
		w.repo.head += "'"
	}
}
