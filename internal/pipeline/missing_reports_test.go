package pipeline

// Every way a report can end without being published has its own record, and by
// 2 January 2027 ten of them had turned out to be read by nobody. Each was found
// only because somebody went looking for one missing vulnerability. This check
// compares the result instead: what NVD published with what the briefs list. The
// ways it can fail, written before the code:
//
//	1. a vulnerability without a report is not noticed, however its report ended
//	2. one that has a report, or is about to get one, starts again
//	3. one that is not wanted starts again: a person rejected it, its class is
//	   skipped on purpose, or it is too old to be news
//	4. the restarts do not end, come all at once, or ask NVD too often
//	5. NVD is down, and the other restarts stop or it is never asked again
//	6. nobody can see what is missing

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

const reportedCVE = "CVE-2026-4242" // of the fixture's source

// writes saves a brief of another source that lists the CVEs.
func (f *shelvedFixture) writes(id, status string, cves ...string) {
	f.t.Helper()
	draft := &storage.Draft{ID: id, Status: status, Source: "bsi", SourceIDs: `["bsi:` + id + `"]`, BriefYAML: recoveryBase + "cves: [" + strings.Join(cves, ", ") + "]\n", CreatedAt: time.Now().Add(-10 * time.Minute)}
	if err := f.db.CreateDraft(draft); err != nil {
		f.t.Fatal(err)
	}
	for _, cve := range cves {
		if err := f.db.IndexContent(&storage.ContentIndexEntry{CVEID: cve, DraftID: id, SourceID: "bsi:" + id, Source: "bsi", CreatedAt: time.Now()}); err != nil {
			f.t.Fatal(err)
		}
	}
}

// ends finishes the source without a brief.
func (f *shelvedFixture) ends() {
	f.t.Helper()
	if err := f.db.MarkSeenRevision(shelvedSourceID, "nvd", f.source.Title, f.source.ContentRevision()); err != nil {
		f.t.Fatal(err)
	}
}

// waitsForAPerson holds the source, which keeps the revision that the hold is
// about unfinished.
func (f *shelvedFixture) waitsForAPerson(hold func(key string, state processingCandidate) error) {
	f.t.Helper()
	f.sqlite(`DELETE FROM seen_items`)
	f.arrives(f.source)
	item := f.source
	item.Revision = item.ContentRevision()
	if err := hold(f.p.processingInputKey(item), processingCandidate{Item: item, AttemptID: "attempt"}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *shelvedFixture) mergeWaitsForAPerson() {
	f.t.Helper()
	f.waitsForAPerson(func(key string, state processingCandidate) error {
		state.MergeDraftID = "other"
		return f.p.holdMergeCandidate(key, state, "incoming claims unsupported")
	})
}

func (f *shelvedFixture) correctionWaitsForAPerson() {
	f.t.Helper()
	f.waitsForAPerson(func(key string, state processingCandidate) error {
		state.RebuildDraftID = "other"
		return f.p.holdDraftRebuild(key, state, "candidate", "needs a person")
	})
}

func TestVulnerabilityWithoutReportStartsAgain(t *testing.T) {
	for name, end := range map[string]func(f *shelvedFixture){
		"no poll ever returned it":      func(f *shelvedFixture) { f.sqlite(`DELETE FROM seen_items`) },
		"it was dropped as a duplicate": (*shelvedFixture).ends,
		"it was folded into the brief of another vulnerability": func(f *shelvedFixture) {
			if draft, err := f.db.GetDraft("other"); err != nil || draft == nil {
				f.writes("other", storage.StatusApproved, "CVE-2026-7000")
			}
			if err := f.db.AppendDraftReferenceWithSource("other", "[corroborated] nvd", shelvedSourceID); err != nil {
				f.t.Fatal(err)
			}
			f.ends()
		},
		"its merge waits for a person":      (*shelvedFixture).mergeWaitsForAPerson,
		"its correction waits for a person": (*shelvedFixture).correctionWaitsForAPerson,
	} {
		t.Run(name, func(t *testing.T) {
			f := newShelvedFixture(t)
			f.discarded()
			nvd, now := f.nvd(), time.Now()
			for i, build := range []string{"build-1", "build-2"} {
				end(f)
				at := now.Add(time.Duration(i) * time.Hour)
				f.wantCheck(build, nvd, at, shelvedSourceID)
				end(f)
				f.wantCheck(build, nvd, at.Add(6*time.Minute))
			}
		})
	}
}

// The whole way: a source that was folded into the brief of another
// vulnerability is new work.
func TestVulnerabilityStartedAgainIsNewWork(t *testing.T) {
	f := newShelvedFixture(t)
	f.discarded()
	f.writes("other", storage.StatusApproved, "CVE-2026-7000")
	if err := f.db.AppendDraftReferenceWithSource("other", "[corroborated] nvd", shelvedSourceID); err != nil {
		t.Fatal(err)
	}
	f.wantCheck("build-1", f.nvd(), time.Now(), shelvedSourceID)
	f.round(f.source)
	if len(f.asked) == 0 || !strings.HasSuffix(f.asked[0], shelvedSourceID) {
		t.Fatalf("model calls=%v: want the source processed", f.asked)
	}
}

func TestVulnerabilityThatNeedsNoNewReportDoesNotStart(t *testing.T) {
	listed := func(status string, cves ...string) func(f *shelvedFixture, nvd *shelvedNVD) {
		return func(f *shelvedFixture, _ *shelvedNVD) { f.writes("other", status, cves...) }
	}
	changed := func(change func(item *scraper.RawItem)) func(f *shelvedFixture, nvd *shelvedNVD) {
		return func(_ *shelvedFixture, nvd *shelvedNVD) {
			item := nvd.items[shelvedSourceID]
			change(&item)
			nvd.items[shelvedSourceID] = item
		}
	}
	for name, prepare := range map[string]func(f *shelvedFixture, nvd *shelvedNVD){
		"a brief lists it":              listed(storage.StatusApproved, reportedCVE),
		"a collective report lists it":  listed(storage.StatusApproved, "CVE-2026-7000", reportedCVE, "CVE-2026-7001"),
		"a brief that lists it waits":   listed(storage.StatusPending, reportedCVE),
		"the pipeline is working on it": func(f *shelvedFixture, _ *shelvedNVD) { f.sqlite(`DELETE FROM seen_items`); f.arrives(f.source) },
		"a later version waits behind one held for a person": func(f *shelvedFixture, _ *shelvedNVD) {
			f.mergeWaitsForAPerson()
			f.arrives(f.revised())
		},
		"NVD published it an hour ago": changed(func(item *scraper.RawItem) { item.PublishedAt = time.Now().Add(-time.Hour) }),
		"it is too old to be news": changed(func(item *scraper.RawItem) {
			item.PublishedAt = time.Now().Add(-editorialHoldReleaseWindow - time.Hour)
		}),
		"its class is skipped on purpose":    changed(func(item *scraper.RawItem) { item.Content = "A regular expression denial of service in WidgetServer." }),
		"a person rejected the report of it": func(f *shelvedFixture, _ *shelvedNVD) { f.sqlite(`UPDATE drafts SET reject_reason = 'not relevant'`) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newShelvedFixture(t)
			f.discarded()
			nvd := f.nvd()
			prepare(f, nvd)
			f.wantCheck("build-1", nvd, time.Now())
			if line := f.count(); line["missing"] != 0.0 {
				t.Fatalf("counted as missing: %v", line)
			}
		})
	}
}

// count returns the daily log line about reports that were not published.
func (f *shelvedFixture) count() map[string]any {
	f.t.Helper()
	for _, line := range logLines(f.t, f.log.String()) {
		if line["msg"] == "reports set aside in the last seven days" {
			return line
		}
	}
	return nil
}

// What ended without a report is taken up within minutes, and what was reported
// meanwhile is not, although NVD is asked for its list only now and then.
func TestListOfNVDIsReadFourTimesADay(t *testing.T) {
	f := newShelvedFixture(t)
	f.discarded()
	nvd, now := f.nvd(), time.Now()
	reported := f.record(nvd, "CVE-2026-5001")
	f.sqlite(`DELETE FROM seen_items`)
	f.arrives(f.source)
	f.arrives(reported)
	m := f.monitor("build-1", nvd)
	want := func(after time.Duration, lists int, ids ...string) {
		t.Helper()
		if got, failed := f.run(m, now.Add(after)); failed || fmt.Sprint(got) != fmt.Sprint(ids) || nvd.listed != lists {
			t.Fatalf("after %v: started %v, failed=%v, lists read %d; want %v and %d\n%s", after, got, failed, nvd.listed, ids, lists, f.log.String())
		}
	}
	want(0, 1)
	f.ends()
	f.writes("new", storage.StatusApproved, "CVE-2026-5001")
	if err := f.db.MarkSeenRevision(reported.SourceID, "nvd", reported.Title, reported.ContentRevision()); err != nil {
		t.Fatal(err)
	}
	want(6*time.Minute, 1, shelvedSourceID)
	want(5*time.Hour, 1)
	want(6*time.Hour+time.Minute, 2)
}

func TestListThatCannotBeReadDelaysNothingElse(t *testing.T) {
	f := newShelvedFixture(t) // its brief was set aside
	nvd, now := f.nvd(), time.Now()
	missing := f.record(nvd, "CVE-2026-5001")
	nvd.listDown = true
	m := f.monitor("build-1", nvd)
	got, failed := f.run(m, now)
	if !failed || fmt.Sprint(got) != fmt.Sprint([]string{shelvedSourceID}) || !strings.Contains(f.log.String(), "503 no list available") || f.count() != nil {
		t.Fatalf("started %v, failed=%v, count=%v: want the brief set aside started, the failure logged and nothing counted", got, failed, f.count())
	}
	nvd.listDown = false
	if got, _ := f.run(m, now.Add(30*time.Minute)); len(got) != 0 || nvd.listed != 1 {
		t.Fatalf("started %v, lists read %d: want NVD left alone for an hour", got, nvd.listed)
	}
	if got, failed := f.run(m, now.Add(61*time.Minute)); failed || fmt.Sprint(got) != fmt.Sprint([]string{missing.SourceID}) {
		t.Fatalf("started %v, failed=%v, want %s", got, failed, missing.SourceID)
	}
}

func TestMissingReportsStartFewAtATimeAndAreNamedInTheLog(t *testing.T) {
	f := newShelvedFixture(t)
	nvd, now := f.nvd(), time.Now()
	delete(nvd.items, shelvedSourceID)
	f.discarded()
	var ids []string
	for i := range shelvedRestartsPerCheck + 1 {
		item := f.record(nvd, fmt.Sprintf("CVE-2026-500%d", i))
		item.PublishedAt = now.Add(-time.Duration(i+10) * time.Hour)
		nvd.items[item.SourceID] = item
		ids = append(ids, item.SourceID)
	}
	f.wantCheck("build-1", nvd, now, ids[:shelvedRestartsPerCheck]...)
	if line := f.count(); line["missing"] != float64(len(ids)) || line["missing_ids"] != strings.Join(ids, ",") || line["held"] != 0.0 {
		t.Fatalf("the log does not name what is missing, newest first: %v", line)
	}
	f.wantCheck("build-1", nvd, now.Add(6*time.Minute), ids[shelvedRestartsPerCheck])
	if len(nvd.asked) != 0 {
		t.Fatalf("NVD was asked again for records it had listed: %v", nvd.asked)
	}
}
