package publisher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/paidadmission"
)

// --- item 1 and 2: only the long-running service prunes -------------------

func TestObjectPruneRequiresExplicitServiceOption(t *testing.T) {
	f := newPruneFixture(t)
	f.p.objectPruning = false // retention is set, the option is not
	stale := f.object(60 * 24 * time.Hour)
	f.seedMarks(map[string]time.Time{stale: f.now.Add(-30 * 24 * time.Hour)})
	before := string(f.store.data)
	if err := publishObjectTestFile(f, "output/briefs/2026-12.json", strings.Repeat("a", 4096)); err != nil {
		t.Fatal(err)
	}
	f.run()
	if f.gcs.lists != 0 || len(f.gcs.deletes) != 0 {
		t.Fatalf("publisher without the option listed or deleted: lists=%d deletes=%v", f.gcs.lists, f.gcs.deletes)
	}
	if f.store.saves != 0 || string(f.store.data) != before {
		t.Fatalf("publisher without the option touched the state file (saves=%d)", f.store.saves)
	}
	if !f.gcs.exists(prunePrefix + "/" + stale + ".json") {
		t.Fatal("object deleted")
	}
}

func TestObjectPruningOptionAloneDoesNothingWithoutRetention(t *testing.T) {
	f := newPruneFixture(t)
	f.p.settings.ObjectRetention = 0
	if !f.p.ObjectPruningEnabled() {
		t.Fatal("option not recorded")
	}
	f.run()
	if f.gcs.requestCount() != 0 || f.logs.Len() != 0 {
		t.Fatal("pass ran without retention")
	}
}

func TestNoteObjectStoredIsNoopUnlessPruningEnabled(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		f := newPruneFixture(t)
		f.p.objectPruning = enabled
		if err := publishObjectTestFile(f, "output/briefs/2026-12.json", strings.Repeat("a", 4096)); err != nil {
			t.Fatal(err)
		}
		f.p.pruneMu.Lock()
		n := len(f.p.recentObjects)
		f.p.pruneMu.Unlock()
		if enabled && n == 0 {
			t.Fatal("enabled publisher did not record the stored object")
		}
		if !enabled && n != 0 {
			t.Fatalf("recentObjects grew to %d in a publisher that never prunes", n)
		}
	}
}

// --- item 3: the blob cache follows the tree -------------------------------

func TestObjectPruneBlobCacheHoldsExactlyTheCurrentBlobs(t *testing.T) {
	f := newPruneFixture(t)
	for i := 0; i < 30; i++ {
		f.reference(fmt.Sprintf("output/briefs/p%02d.json", i), f.object(60*24*time.Hour))
	}
	f.run()
	f.expectPass(30, 30, 0, 0, 0)
	if got := len(f.p.pruneBlobs); got != 30 {
		t.Fatalf("cache %d", got)
	}
	// Change the tree: drop five pointers, add three. Unchanged blobs must not
	// be fetched again and removed blobs must leave the cache.
	for i := 0; i < 5; i++ {
		f.unreference(fmt.Sprintf("output/briefs/p%02d.json", i))
	}
	for i := 0; i < 3; i++ {
		f.reference(fmt.Sprintf("output/briefs/n%02d.json", i), f.object(60*24*time.Hour))
	}
	fetched := countRequests(f.repo, "GET git/blobs/")
	f.run()
	if again := countRequests(f.repo, "GET git/blobs/"); again-fetched != 3 {
		t.Fatalf("fetched %d blobs after the change, want only the 3 new ones", again-fetched)
	}
	want := map[string]bool{}
	for path, raw := range f.repo.files {
		if strings.HasSuffix(path, ".json") {
			want[gitBlobSHA(raw)] = true
		}
	}
	if len(f.p.pruneBlobs) != len(want) {
		t.Fatalf("cache has %d entries, tree has %d candidate blobs", len(f.p.pruneBlobs), len(want))
	}
	for sha := range f.p.pruneBlobs {
		if !want[sha] {
			t.Fatalf("cache kept blob %s that is not in the tree", sha)
		}
	}
}

// --- item 5: a pass never touches paid admission ---------------------------

func TestObjectPruneDoesNotCloseUninitializedAdmissionGate(t *testing.T) {
	f := newPruneFixture(t)
	gate := paidadmission.New()
	gate.Release() // open, as after a clean start; uninitialized state would close it
	WithPaidAdmission(gate)(f.p)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	f.run()
	f.expectPass(1, 1, 0, 0, 0)
	if gate.Closed() {
		t.Fatal("a maintenance pass closed the paid admission gate")
	}
	if f.p.admissionState.initialized || f.p.admissionState.hold != nil {
		t.Fatalf("admission state changed: %+v", f.p.admissionState)
	}
}

func TestObjectPruneQuota403LeavesAdmissionUntouched(t *testing.T) {
	f := newPruneFixture(t)
	db := outboxTestDB(t)
	WithOutbox(db)(f.p)
	gate := paidadmission.New()
	WithPaidAdmission(gate)(f.p)
	if err := f.p.InitializePaidAdmission(); err != nil || gate.Closed() {
		t.Fatalf("bootstrap: %v closed=%v", err, gate.Closed())
	}
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	stale := f.object(60 * 24 * time.Hour)
	f.seedMarks(map[string]time.Time{stale: f.now.Add(-30 * 24 * time.Hour)})
	interceptPublicationAPI(t, f.repo, f.p, func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/git/trees/") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, repositoryQuotaBody)
			return true
		}
		return false
	})
	f.run()
	rec := f.expectSkipped("tree_unavailable")
	if strings.Contains(fmt.Sprint(rec["error"]), "paid work held") {
		t.Fatalf("pass produced a quota admission error: %v", rec["error"])
	}
	hold, token, err := db.LoadPaidAdmission()
	if err != nil || hold != nil || token != "" || gate.Closed() || f.p.admissionState.hold != nil || f.p.admissionState.stopped {
		t.Fatalf("admission changed by a maintenance read: hold=%v token=%q closed=%v err=%v", hold, token, gate.Closed(), err)
	}
}

func TestMaintenanceReadMarkerOnlyAffectsMarkedContexts(t *testing.T) {
	f := newPruneFixture(t)
	db := outboxTestDB(t)
	WithOutbox(db)(f.p)
	gate := paidadmission.New()
	WithPaidAdmission(gate)(f.p)
	if err := f.p.InitializePaidAdmission(); err != nil {
		t.Fatal(err)
	}
	interceptPublicationAPI(t, f.repo, f.p, func(w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, repositoryQuotaBody)
		return true
	})
	// Without the marker the quota response still opens a hold, unchanged.
	err := f.p.gitJSON(t.Context(), http.MethodGet, "git/ref/heads/main", nil, nil, nil)
	if err == nil || !gate.Closed() {
		t.Fatalf("unmarked read did not hold: %v closed=%v", err, gate.Closed())
	}
}

// --- item 6: a pass never sleeps on the rate limit -------------------------

func TestObjectPruneSkipsInsteadOfSleepingOnRateLimit(t *testing.T) {
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	stale := f.object(60 * 24 * time.Hour)
	f.seedMarks(map[string]time.Time{stale: f.now.Add(-30 * 24 * time.Hour)})
	f.p.rateLimitMu.Lock()
	f.p.rateLimitRemaining = 1
	f.p.rateLimitReset = time.Now().Add(24 * time.Hour)
	f.p.rateLimitMu.Unlock()
	start := time.Now()
	f.run()
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("pass took %s", elapsed)
	}
	f.expectSkipped("github_rate_limited")
	if !f.gcs.exists(prunePrefix + "/" + stale + ".json") {
		t.Fatal("deleted while rate limited")
	}
}

func TestObjectPruneSkipsWhenRateLimitIsHitDuringBlobReads(t *testing.T) {
	f := newPruneFixture(t)
	f.reference("output/briefs/a.json", f.object(60*24*time.Hour))
	f.reference("output/briefs/b.json", f.object(60*24*time.Hour))
	interceptPublicationAPI(t, f.repo, f.p, func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/git/blobs/") {
			f.p.rateLimitMu.Lock()
			f.p.rateLimitRemaining = 1
			f.p.rateLimitReset = time.Now().Add(24 * time.Hour)
			f.p.rateLimitMu.Unlock()
		}
		return false
	})
	start := time.Now()
	f.run()
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("pass slept")
	}
	f.expectSkipped("github_rate_limited")
}

func TestObjectPruneDoesNotRetryOrBackOffOnServerErrors(t *testing.T) {
	f, stale := truncatedFixture(t)
	(&treeFake{truncRecursive: map[string]bool{"": true}, failDir: map[string]bool{"output": true}}).install(t, f)
	start := time.Now()
	f.run()
	if time.Since(start) > time.Second {
		t.Fatalf("pass backed off for %s", time.Since(start))
	}
	f.expectSkipped("tree_unavailable")
	if !f.gcs.exists(prunePrefix + "/" + stale + ".json") {
		t.Fatal("deleted after an abort")
	}
}

func TestAwaitRateLimitBehaviorWithoutMarkerIsUnchanged(t *testing.T) {
	f := newPruneFixture(t)
	f.p.rateLimitMu.Lock()
	f.p.rateLimitRemaining = 1
	f.p.rateLimitReset = time.Now().Add(24 * time.Hour)
	f.p.rateLimitMu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	err := f.p.awaitRateLimit(ctx)
	if errors.Is(err, errRateLimitedRead) || err == nil {
		t.Fatalf("unmarked context: %v", err)
	}
	if err := f.p.awaitRateLimit(withMaintenanceRead(t.Context())); !errors.Is(err, errRateLimitedRead) {
		t.Fatalf("marked context: %v", err)
	}
}

// --- item 7: marks need continuous observation -----------------------------

func (f *pruneFixture) seedRawState(marks map[string]time.Time, lastPass any) {
	f.t.Helper()
	state := map[string]any{"version": 1, "bucket": pruneBucket, "prefix": prunePrefix, "unreferenced_since": marks}
	if lastPass != nil {
		state["last_pass"] = lastPass
	}
	raw, err := json.Marshal(state)
	if err != nil {
		f.t.Fatal(err)
	}
	f.store.data = raw
	f.store.saves = 0
}

func TestObjectPruneMarksSurviveAShortGap(t *testing.T) {
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	stale := f.object(60 * 24 * time.Hour)
	f.seedRawState(map[string]time.Time{stale: f.now.Add(-30 * 24 * time.Hour)}, f.now.Add(-23*time.Hour))
	f.run()
	f.expectPass(1, 2, 1, 1, 1)
	if rec := f.record("feed object pruning pass"); rec["timers_restarted"] != nil {
		t.Fatalf("timers restarted after 23h: %v", rec)
	}
}

func TestObjectPruneTimersRestartWithoutContinuousObservation(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for name, lastPass := range map[string]any{
		"25h gap":        now.Add(-25 * time.Hour),
		"missing field":  nil,
		"future instant": now.Add(time.Hour),
	} {
		t.Run(name, func(t *testing.T) {
			f := newPruneFixture(t)
			f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
			stale := f.object(60 * 24 * time.Hour)
			f.seedRawState(map[string]time.Time{stale: now.Add(-30 * 24 * time.Hour)}, lastPass)
			f.run()
			rec := f.expectPass(1, 2, 1, 0, 0)
			if rec["timers_restarted"] != true {
				t.Fatalf("restart not logged: %v", rec)
			}
			if !f.marks()[stale].Equal(f.now) {
				t.Fatalf("mark %v was not restarted", f.marks()[stale])
			}
			start := f.now
			for day := 1; day <= 7; day++ {
				f.now = start.Add(time.Duration(day) * 24 * time.Hour)
				f.run()
				if day < 7 {
					f.expectPass(1, 2, 1, 0, 0)
				} else {
					rec = f.expectPass(1, 2, 1, 1, 1)
					if rec["timers_restarted"] != nil {
						t.Fatal("daily passes should not restart timers")
					}
				}
			}
		})
	}
}

// --- item 8: a damaged published tree is an ERROR --------------------------

func (f *pruneFixture) expectDamagedTreeError(reason string) map[string]any {
	f.t.Helper()
	var hits []map[string]any
	for _, rec := range f.records() {
		if rec["msg"] == "feed object pruning skipped" {
			f.t.Fatalf("damaged tree logged as a plain skip: %v", rec)
		}
		if rec["reason"] == reason {
			hits = append(hits, rec)
		}
	}
	if len(hits) != 1 || hits[0]["level"] != "ERROR" || !strings.Contains(fmt.Sprint(hits[0]["msg"]), "references a feed object that is missing or has the wrong size") {
		f.t.Fatalf("want one ERROR for %q, got %v\n%s", reason, hits, f.logs.String())
	}
	if len(f.gcs.deletes) != 0 {
		f.t.Fatalf("deleted %v", f.gcs.deletes)
	}
	return hits[0]
}

// --- item 9: truncated tree listings ---------------------------------------

type treeFake struct {
	truncRecursive map[string]bool
	truncFlat      map[string]bool
	failDir        map[string]bool
	extraFlat      map[string][]map[string]any
	requests       int
}

func (tf *treeFake) install(t *testing.T, f *pruneFixture) {
	t.Helper()
	interceptPublicationAPI(t, f.repo, f.p, func(w http.ResponseWriter, r *http.Request) bool {
		_, sha, ok := strings.Cut(r.URL.Path, "/git/trees/")
		if !ok || r.Method != http.MethodGet {
			return false
		}
		tf.requests++
		dir := ""
		switch {
		case sha == "tree-"+f.repo.head:
		case strings.HasPrefix(sha, "dir:"):
			dir = strings.TrimPrefix(sha, "dir:")
		default:
			return false
		}
		if tf.failDir[dir] {
			w.WriteHeader(http.StatusInternalServerError)
			return true
		}
		files := map[string][]byte{}
		for path, raw := range f.repo.files {
			if dir == "" {
				files[path] = raw
			} else if rel, ok := strings.CutPrefix(path, dir+"/"); ok {
				files[rel] = raw
			}
		}
		join := func(name string) string {
			if dir == "" {
				return name
			}
			return dir + "/" + name
		}
		entries := []map[string]any{}
		names := make([]string, 0, len(files))
		for path := range files {
			names = append(names, path)
		}
		sort.Strings(names)
		if r.URL.Query().Get("recursive") == "1" {
			if tf.truncRecursive[dir] {
				// A partial listing: one blob only.
				entries = append(entries, map[string]any{"path": names[0], "mode": "100644", "type": "blob", "sha": gitBlobSHA(files[names[0]]), "size": len(files[names[0]])})
				_ = json.NewEncoder(w).Encode(map[string]any{"sha": sha, "tree": entries, "truncated": true})
				return true
			}
			seen := map[string]bool{}
			for _, path := range names {
				entries = append(entries, map[string]any{"path": path, "mode": "100644", "type": "blob", "sha": gitBlobSHA(files[path]), "size": len(files[path])})
				for slash := strings.LastIndex(path, "/"); slash >= 0; slash = strings.LastIndex(path[:slash], "/") {
					if sub := path[:slash]; !seen[sub] {
						seen[sub] = true
						entries = append(entries, map[string]any{"path": sub, "mode": "040000", "type": "tree", "sha": "dir:" + join(sub)})
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": sha, "tree": entries, "truncated": false})
			return true
		}
		seen := map[string]bool{}
		for _, path := range names {
			head, _, nested := strings.Cut(path, "/")
			if !nested {
				entries = append(entries, map[string]any{"path": path, "mode": "100644", "type": "blob", "sha": gitBlobSHA(files[path]), "size": len(files[path])})
			} else if !seen[head] {
				seen[head] = true
				entries = append(entries, map[string]any{"path": head, "mode": "040000", "type": "tree", "sha": "dir:" + join(head)})
			}
		}
		entries = append(entries, tf.extraFlat[dir]...)
		_ = json.NewEncoder(w).Encode(map[string]any{"sha": sha, "tree": entries, "truncated": tf.truncFlat[dir]})
		return true
	})
}

// truncatedFixture holds pointers spread over the root and nested sub-trees,
// one stale object that must be deletable if (and only if) the pass completes.
func truncatedFixture(t *testing.T) (*pruneFixture, string) {
	f := newPruneFixture(t)
	f.reference("top.json", f.object(60*24*time.Hour))
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	f.reference("output/stix/index.json", f.object(60*24*time.Hour))
	f.reference("output/stix/deep/er/a.json", f.object(60*24*time.Hour))
	f.setFile("output/notes.txt", []byte(`{"not":"a pointer"}`))
	stale := f.object(60 * 24 * time.Hour)
	f.seedMarks(map[string]time.Time{stale: f.now.Add(-30 * 24 * time.Hour)})
	return f, stale
}

func TestObjectPruneTruncatedTreeGivesTheSameReferencedSet(t *testing.T) {
	plain, stale := truncatedFixture(t)
	(&treeFake{}).install(t, plain)
	plain.run()
	plain.expectPass(4, 5, 1, 1, 1)
	if plain.gcs.exists(prunePrefix + "/" + stale + ".json") {
		t.Fatal("baseline did not delete the stale object")
	}
	for name, tf := range map[string]*treeFake{
		"root truncated":   {truncRecursive: map[string]bool{"": true}},
		"nested truncated": {truncRecursive: map[string]bool{"": true, "output": true}},
		"all but leaf":     {truncRecursive: map[string]bool{"": true, "output": true, "output/stix": true}},
	} {
		t.Run(name, func(t *testing.T) {
			f, stale := truncatedFixture(t)
			tf.install(t, f)
			f.run()
			f.expectPass(4, 5, 1, 1, 1)
			if f.gcs.exists(prunePrefix+"/"+stale+".json") || len(f.gcs.deletes) != 1 {
				t.Fatalf("deletes %v", f.gcs.deletes)
			}
			if tf.requests < 3 {
				t.Fatalf("fallback not exercised: %d tree requests", tf.requests)
			}
		})
	}
}

func TestObjectPruneTruncatedTreeAbortsFailClosed(t *testing.T) {
	for name, tf := range map[string]*treeFake{
		"non-recursive truncated":  {truncRecursive: map[string]bool{"": true}, truncFlat: map[string]bool{"": true}},
		"nested flat truncated":    {truncRecursive: map[string]bool{"": true, "output": true}, truncFlat: map[string]bool{"output": true}},
		"sub-tree fails":           {truncRecursive: map[string]bool{"": true}, failDir: map[string]bool{"output": true}},
		"deep sub-tree fails":      {truncRecursive: map[string]bool{"": true, "output": true, "output/stix": true, "output/stix/deep": true}, failDir: map[string]bool{"output/stix/deep/er": true}},
		"root flat request fails":  {truncRecursive: map[string]bool{"": true}, failDir: map[string]bool{"": true}},
		"unexpected entry type":    {truncRecursive: map[string]bool{"": true}, extraFlat: map[string][]map[string]any{"": {{"path": "odd", "mode": "120000", "type": "symlink", "sha": "x"}}}},
		"entry with empty type":    {truncRecursive: map[string]bool{"": true}, extraFlat: map[string][]map[string]any{"": {{"path": "odd", "mode": "100644", "type": "", "sha": "x"}}}},
		"duplicate flat blob path": {truncRecursive: map[string]bool{"": true}, extraFlat: map[string][]map[string]any{"": {{"path": "top.json", "mode": "100644", "type": "blob", "sha": "x", "size": 3}}}},
	} {
		t.Run(name, func(t *testing.T) {
			f, stale := truncatedFixture(t)
			tf.install(t, f)
			f.run()
			f.expectSkipped("tree_unavailable")
			if !f.gcs.exists(prunePrefix + "/" + stale + ".json") {
				t.Fatal("deleted after an abort")
			}
		})
	}
}

func TestObjectPruneTruncatedTreeIgnoresSubmodules(t *testing.T) {
	f, _ := truncatedFixture(t)
	(&treeFake{truncRecursive: map[string]bool{"": true}, extraFlat: map[string][]map[string]any{"": {{"path": "vendor", "mode": "160000", "type": "commit", "sha": "abc"}}}}).install(t, f)
	f.run()
	f.expectPass(4, 5, 1, 1, 1)
}

func TestObjectPruneTreeRequestCap(t *testing.T) {
	// One recursive request for the root, one flat request, one per sub-tree.
	// 254 sub-trees need exactly 256 requests; 255 need 257.
	build := func(subtrees int) (*pruneFixture, *treeFake, string) {
		f := newPruneFixture(t)
		hash := f.object(60 * 24 * time.Hour)
		for i := 0; i < subtrees; i++ {
			f.reference(fmt.Sprintf("d%03d/p.json", i), hash)
		}
		stale := f.object(60 * 24 * time.Hour)
		f.seedMarks(map[string]time.Time{stale: f.now.Add(-30 * 24 * time.Hour)})
		tf := &treeFake{truncRecursive: map[string]bool{"": true}}
		tf.install(t, f)
		return f, tf, stale
	}
	f, tf, stale := build(254)
	f.run()
	f.expectPass(1, 2, 1, 1, 1)
	if tf.requests != 256 || f.gcs.exists(prunePrefix+"/"+stale+".json") {
		t.Fatalf("requests=%d", tf.requests)
	}
	f, tf, stale = build(255)
	f.run()
	f.expectSkipped("tree_unavailable")
	if tf.requests > 256 || !f.gcs.exists(prunePrefix+"/"+stale+".json") {
		t.Fatalf("requests=%d, want the cap enforced before request 257", tf.requests)
	}
}

func TestRebaseTreeHelperCompletesTruncatedTreesByLevel(t *testing.T) {
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	_, tree, err := f.p.pruneHead(t.Context()) // makes the fake publish the head tree
	if err != nil {
		t.Fatal(err)
	}
	tf := &treeFake{}
	tf.install(t, f)
	want, err := f.p.publicationTree(tree)
	if err != nil {
		t.Fatalf("untruncated tree refused: %v", err)
	}
	tf.truncRecursive = map[string]bool{"": true}
	got, err := f.p.publicationTree(tree)
	if err != nil {
		t.Fatalf("truncated tree fallback failed: %v", err)
	}
	if !maps.Equal(got, want) {
		t.Fatalf("truncated tree entries differ:\n got: %#v\nwant: %#v", got, want)
	}
	if tf.requests < 4 {
		t.Fatalf("fallback not exercised: %d tree requests", tf.requests)
	}
}

// --- item 10: where pointers may live ---------------------------------------

func TestFeedPointerPathPredicate(t *testing.T) {
	for path, want := range map[string]bool{
		"output/briefs/2026-12.json": true, "a.json": true, "x/y/z.json": true,
		"output/briefs/2026-12.md": false, "output/x.json.bak": false, "json": false, "": false, "output/stix/x.JSON": false,
	} {
		if got := feedPointerPath(path); got != want {
			t.Errorf("feedPointerPath(%q)=%v want %v", path, got, want)
		}
	}
}

func TestPointerWritersRefuseNonJSONPaths(t *testing.T) {
	f := newPruneFixture(t)
	check := func(name string, write func() error) {
		t.Helper()
		before := len(f.gcs.objects)
		requests := len(f.repo.requests)
		err := write()
		if err == nil {
			t.Fatalf("%s wrote a pointer to a non-.json path", name)
		}
		if len(f.gcs.objects) != before || f.gcs.requestCount() != 0 {
			t.Fatalf("%s uploaded to the bucket before refusing", name)
		}
		for _, req := range f.repo.requests[requests:] {
			if strings.HasPrefix(req, "PUT ") {
				t.Fatalf("%s committed %q", name, req)
			}
		}
	}
	check("putFile", func() error {
		_, err := f.p.putFile("output/briefs/2026-12.txt", &BundleManifest{Content: "AAAA"}, "", "x")
		return err
	})
	check("putSTIXPayload", func() error {
		return f.p.putSTIXPayload("output/stix/x.md", []byte(`{"type":"bundle"}`), "", "x")
	})
	check("publishSTIXCompatibilityAlias", func() error {
		return f.p.publishSTIXCompatibilityAlias("output/stix/alias.md", []byte(`{"type":"bundle"}`), "x")
	})
	if f.repo.refUpdates != 0 {
		t.Fatal("a refused pointer produced a commit")
	}
}

// A recursive listing holds blobs, directories and submodule pointers. Any
// other entry type means the listing is not understood, so nothing is deleted.
func TestObjectPruneRefusesUnknownTreeEntryTypes(t *testing.T) {
	for _, tc := range []struct {
		entryType string
		refused   bool
	}{{"commit", false}, {"tag", true}} {
		t.Run(tc.entryType, func(t *testing.T) {
			f := newPruneFixture(t)
			f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
			stale := f.object(60 * 24 * time.Hour)
			f.seedMarks(map[string]time.Time{stale: f.now.Add(-30 * 24 * time.Hour)})
			interceptPublicationAPI(t, f.repo, f.p, func(w http.ResponseWriter, r *http.Request) bool {
				_, sha, ok := strings.Cut(r.URL.Path, "/git/trees/")
				if !ok || r.Method != http.MethodGet || r.URL.Query().Get("recursive") != "1" {
					return false
				}
				f.repo.mu.Lock()
				entries := fakeRecursiveTree(f.repo.files, false)
				f.repo.mu.Unlock()
				entries = append(entries, map[string]any{"path": "vendored", "mode": "160000", "type": tc.entryType, "sha": strings.Repeat("a", 40)})
				_ = json.NewEncoder(w).Encode(map[string]any{"sha": sha, "tree": entries, "truncated": false})
				return true
			})
			f.run()
			if tc.refused {
				f.expectSkipped("tree_unavailable")
				if !f.gcs.exists(prunePrefix + "/" + stale + ".json") {
					t.Fatal("deleted an object from a tree listing with an unknown entry type")
				}
				return
			}
			f.expectPass(1, 2, 1, 1, 1)
		})
	}
}

// A listing whose page token stops advancing is refused on the repeated token,
// not after the page cap.
func TestObjectPruneRefusesListingThatDoesNotAdvance(t *testing.T) {
	f := newPruneFixture(t)
	f.reference("output/briefs/2026-12.json", f.object(60*24*time.Hour))
	f.gcs.listBody = `{"nextPageToken":"again"}`
	f.run()
	f.expectSkipped("list_failed")
	if f.gcs.lists > 3 {
		t.Fatalf("listed %d pages before refusing a repeated page token", f.gcs.lists)
	}
}
