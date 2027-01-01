package pipeline

// The check replays a CVE's given-up items itself, from the copies kept with
// their quarantine, before it asks a human. The ways this can fail, written
// before the code; each is named at the test that covers it:
//
//	 1. a record that waits for a person (editorial hold of a merge or a
//	    rebuild, abandoned by an operator, written by an older release) is
//	    replayed, and what the editor was to look at is deleted
//	 2. loop: the running build replays what it gave up itself, also after a
//	    restart; an empty build replays
//	 3. a later build does not replay what an earlier one gave up, or not again
//	 4. a replay while a draft waits (of any age), for any CVE the item names:
//	    a second draft
//	 5. an unusable copy is queued (too old, or too old by the time the replay
//	    source is polled: the runner drops it and record and copy are gone; of
//	    another item; garbled; none; of a source not enabled; without a
//	    publication date and last updated before the cutoff), or the copy of
//	    a source that fetches by ID is not
//	 6. an item that is not given up (queued, saved mid-way, finished) is
//	    replayed, or a copy is replayed over an unfinished queued revision
//	 7. silence without bound: a later replay, of the same item by a later
//	    build or of another item of the CVE, moves the time the alert counts from
//	 8. the alert fires before min_age has passed since the first replay
//	 9. a failed queue write leaves a mark, silences the CVE or stops the
//	    other replays; a failing replay step keeps the CVEs from being reported
//	10. the bound does not hold, skipped items count against it, a CVE whose
//	    replay it cut off is reported in that check, or the rest is never
//	    replayed
//	11. a cancelled context goes on queueing
//	12. backlog is replayed
//	13. a disabled monitor, a monitor without replay or without a build,
//	    Qualifying (and with it `sources unbriefed-cves`) write something
//	14. the limit on reports per check stops the replays of the CVEs after it
//	15. an item of two CVEs is replayed twice, or one of them alerts in the
//	    same check because it was judged before the other replayed the item
//	16. a suppressed CVE uses up a report slot or stores a re-alert time
//	17. a replay makes the item stop counting for a CVE of its record (the
//	    source item does not name it itself), and the CVE is never reported
//	    while the item is stuck
//	18. an item saved mid-way or held, whose record still reads as a give-up,
//	    is replayed and its checkpoint deleted

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/failures"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

const (
	replayCVE      = "CVE-2099-0001"
	replayLookback = 14 * 24 * time.Hour
	replayPickup   = 2 * time.Hour
	earlierBuild   = "build-0"
)

type replayTestSource struct{ name string }

func (s replayTestSource) Name() string { return s.name }
func (s replayTestSource) Poll(context.Context, time.Time) ([]scraper.RawItem, error) {
	return nil, nil
}

type replayTestByID struct{ replayTestSource }

func (replayTestByID) FetchItems(context.Context, []string) ([]scraper.RawItem, error) {
	return nil, nil
}

func replayRunner() *scraper.Runner {
	r := scraper.NewRunner(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), replayLookback)
	for _, name := range []string{"src-a", "src-b", "src-c", "src-d"} {
		r.RegisterWithInterval(replayTestSource{name}, time.Hour)
	}
	r.RegisterWithInterval(replayTestByID{replayTestSource{"byid"}}, time.Hour)
	return r
}

func (f *unbriefedFixture) replayMonitor(build string) *UnbriefedCVEMonitor {
	m := f.monitor()
	m.EnableReplay(replayRunner(), build, replayPickup)
	return m
}

// pipelineOf is the pipeline of a build, as far as giving an item up needs it.
func (f *unbriefedFixture) pipelineOf(build string) *Pipeline {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return &Pipeline{db: f.db, logger: logger, build: build, failures: failures.New(failures.Config{Logger: logger})}
}

func (f *unbriefedFixture) ingest(id, source, revision, payload string) {
	f.t.Helper()
	if err := f.db.CommitIngestion(source, time.Time{}, []storage.IngestionCandidate{{SourceID: id, Source: source, Revision: revision, Payload: payload}}); err != nil {
		f.t.Fatal(err)
	}
}

// giveUpAs plays the pipeline of a build giving an item up: the item is queued
// (as delivered, or from a replay), quarantined with its copy and marked seen,
// which also ends a queued replay of it.
func (f *unbriefedFixture) giveUpAs(build, id, source, title, payload string) {
	f.t.Helper()
	f.ingest(id, source, "r1", payload)
	if err := f.db.QuarantineGivenUpItem(id, source, title, "", "held by grounding", build); err != nil {
		f.t.Fatal(err)
	}
	f.reject(id, source, title)
	f.pending() // prunes the replay of an item that is seen again
}

// regive is giveUpAs for an item seeded by giveUp.
func (f *unbriefedFixture) regive(build, id, cve string) {
	f.t.Helper()
	source, _, _ := strings.Cut(id, ":")
	f.giveUpAs(build, id, source, cve+" seen by "+source, itemPayload(f.t, scraper.RawItem{SourceID: id, Source: source, Title: cve, Revision: "r1"}))
}

func (f *unbriefedFixture) conn() *sql.DB {
	f.t.Helper()
	conn, err := sql.Open("sqlite", f.path)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func (f *unbriefedFixture) exec(conn *sql.DB, query string, args ...any) {
	f.t.Helper()
	if _, err := conn.Exec(query, args...); err != nil {
		f.t.Fatal(err)
	}
}

// givenUpAt moves a give-up to the simulated time it happened at.
func (f *unbriefedFixture) givenUpAt(conn *sql.DB, id string, at time.Time) {
	f.t.Helper()
	f.exec(conn, `UPDATE pipeline_quarantine SET created_at=? WHERE source_id=?`, at.UTC(), id)
	f.exec(conn, `UPDATE seen_items SET seen_at=? WHERE source_id=?`, at.UTC(), id)
}

// giveUpCopy quarantines an item as an earlier build gave it up: queued, held
// with its copy, then marked seen. The payload is what the source delivered.
func (f *unbriefedFixture) giveUpCopy(id, source, title, payload string) {
	f.t.Helper()
	f.giveUpAs(earlierBuild, id, source, title, payload)
}

func itemPayload(t *testing.T, item scraper.RawItem) string {
	t.Helper()
	b, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (f *unbriefedFixture) giveUp(id, cve string) {
	f.t.Helper()
	source, _, _ := strings.Cut(id, ":")
	f.giveUpCopy(id, source, cve+" seen by "+source, itemPayload(f.t, scraper.RawItem{SourceID: id, Source: source, Title: cve, Revision: "r1"}))
}

// oneGivenUp is three sources on the CVE, one of whose items was given up.
func (f *unbriefedFixture) oneGivenUp(cve string) {
	f.reject("src-a:"+cve, "src-a", cve+" one")
	f.reject("src-b:"+cve, "src-b", cve+" two")
	f.giveUp("src-c:"+cve, cve)
}

func (f *unbriefedFixture) pending() []string {
	f.t.Helper()
	items, err := f.db.PendingReplays(time.Time{})
	if err != nil {
		f.t.Fatal(err)
	}
	var ids []string
	for _, raw := range items {
		var item scraper.RawItem
		if err := json.Unmarshal([]byte(raw), &item); err != nil {
			f.t.Fatal(err)
		}
		ids = append(ids, item.SourceID)
	}
	return ids
}

func (f *unbriefedFixture) mark(id string) *storage.DigestState {
	f.t.Helper()
	state, err := f.db.GetDigestState(unbriefedCVEReplayedPrefix + id)
	if err != nil {
		f.t.Fatal(err)
	}
	return state
}

func ofLevel(lines []map[string]any, level string) []map[string]any {
	var out []map[string]any
	for _, l := range lines {
		if l["level"] == level {
			out = append(out, l)
		}
	}
	return out
}

func TestUnbriefedCVEReplay_OncePerBuild(t *testing.T) { // modes 2, 3
	f := newUnbriefedFixture(t)
	f.oneGivenUp(replayCVE)
	id := "src-c:" + replayCVE
	got := f.check(f.replayMonitor("build-1"), 7)
	if len(got) != 1 || got[0]["level"] != "INFO" || got[0]["msg"] != "widely reported CVE has no brief: replaying its given-up item" ||
		got[0]["cve"] != replayCVE || got[0]["source_id"] != id || got[0]["build"] != "build-1" || got[0]["reason"] != "held by grounding" {
		t.Fatalf("want one replay line: %v", got)
	}
	if p := f.pending(); len(p) != 1 || p[0] != id {
		t.Fatalf("queued %v", p)
	}
	if mark := f.mark(id); mark == nil || !mark.LastPublished.Equal(f.at(7)) {
		t.Fatalf("mark %+v", mark)
	}

	// The running build gives the item up again, also across restarts.
	f.regive("build-1", id, replayCVE)
	for _, step := range []float64{7.1, 14, 20} {
		if got := ofLevel(f.check(f.replayMonitor("build-1"), step), "INFO"); len(got) != 0 {
			t.Fatalf("+%vh: one build replayed twice: %v", step, got)
		}
	}
	m := f.replayMonitor("build-2")
	if got := ofLevel(f.check(m, 27), "INFO"); len(got) != 1 {
		t.Fatalf("a later build did not replay: %v", got)
	}
	if mark := f.mark(id); !mark.LastPublished.Equal(f.at(7)) {
		t.Fatalf("the mark is not of the first replay: %v", mark.LastPublished)
	}
	f.regive("build-2", id, replayCVE)
	if got := ofLevel(f.check(m, 40), "INFO"); len(got) != 0 {
		t.Fatalf("the later build replayed its own give-up: %v", got)
	}
	if got := ofLevel(f.check(f.replayMonitor("build-3"), 41), "INFO"); len(got) != 1 {
		t.Fatalf("the build after it did not replay: %v", got)
	}
	// A rollback: a build other than the one that gave up replays, once.
	f.regive("build-2", id, replayCVE)
	if got := ofLevel(f.check(f.replayMonitor("build-1"), 42), "INFO"); len(got) != 1 {
		t.Fatalf("the earlier build did not replay after a rollback: %v", got)
	}
	if got := ofLevel(f.check(f.replayMonitor("build-1"), 43), "INFO"); len(got) != 0 {
		t.Fatalf("replayed twice after the rollback: %v", got)
	}
}

// The pipeline's two give-up paths record the build that gave the item up.
func TestUnbriefedCVEReplay_GiveUpNamesTheBuild(t *testing.T) { // modes 2, 3
	for name, giveUp := range map[string]func(p *Pipeline, item scraper.RawItem) error{
		"ungrounded": func(p *Pipeline, item scraper.RawItem) error {
			return p.quarantineUngrounded(item, "title: x", &UngroundedBriefError{Attempts: 3, Issues: []string{"unsupported"}})
		},
		"invalid brief": func(p *Pipeline, item scraper.RawItem) error {
			return p.quarantineInvalidBrief(item, &InvalidBriefYAMLError{Err: errors.New("bad"), Raw: "title: x"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newUnbriefedFixture(t)
			f.reject("src-a:1", "src-a", replayCVE+" one")
			f.reject("src-b:1", "src-b", replayCVE+" two")
			item := scraper.RawItem{SourceID: "src-c:x", Source: "src-c", Title: replayCVE, Revision: "r1"}
			f.ingest(item.SourceID, item.Source, "r1", itemPayload(t, item))
			if err := giveUp(f.pipelineOf("build-1"), item); err != nil {
				t.Fatal(err)
			}
			if got := f.check(f.replayMonitor("build-1"), 7); len(got) != 1 || got[0]["level"] != "ERROR" || len(f.pending()) != 0 {
				t.Fatalf("the build replayed its own give-up: %v", got)
			}
			if got := ofLevel(f.check(f.replayMonitor("build-2"), 8), "INFO"); len(got) != 1 {
				t.Fatalf("the next build did not replay: %v", got)
			}
		})
	}
}

func TestUnbriefedCVEReplay_RecordsThatWaitForAPerson(t *testing.T) { // mode 1
	item := scraper.RawItem{SourceID: "src-c:x", Source: "src-c", Title: replayCVE, Revision: "r1"}
	for name, hold := range map[string]func(p *Pipeline) error{
		"merged brief held": func(p *Pipeline) error {
			held, err := p.holdMergedBriefForReview("d1", item, "title: merged")
			if err == nil && !held {
				return errors.New("not held")
			}
			return err
		},
		"draft rebuild held": func(p *Pipeline) error {
			return p.holdDraftRebuild("k", processingCandidate{Item: item, RebuildDraftID: "d1"}, "title: rebuilt", "review")
		},
		"abandoned by an operator": func(p *Pipeline) error { return p.dropAbandonedBatchItem(item) },
		"record of an older release": func(p *Pipeline) error {
			return p.db.QuarantinePipelineItem(item.SourceID, item.Source, item.Title, "", "held by grounding")
		},
		"given up without a build": func(p *Pipeline) error {
			p.build = ""
			return p.quarantineUngrounded(item, "title: x", &UngroundedBriefError{Attempts: 3})
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newUnbriefedFixture(t)
			f.reject("src-a:1", "src-a", replayCVE+" one")
			f.reject("src-b:1", "src-b", replayCVE+" two")
			f.ingest(item.SourceID, item.Source, "r1", itemPayload(t, item))
			if err := hold(f.pipelineOf("build-1")); err != nil {
				t.Fatal(err)
			}
			// Finished, so that nothing but the record's kind forbids a replay.
			f.reject(item.SourceID, item.Source, item.Title)
			reason, held, err := f.db.PipelineQuarantineReason(item.SourceID)
			if err != nil || !held {
				t.Fatalf("no record: %v", err)
			}
			got := f.check(f.replayMonitor("build-9"), 7)
			if len(got) != 1 || got[0]["level"] != "ERROR" || len(f.pending()) != 0 || f.mark(item.SourceID) != nil {
				t.Fatalf("want only the alert: %v, queued %v", got, f.pending())
			}
			after, held, err := f.db.PipelineQuarantineReason(item.SourceID)
			_, kept, err2 := f.db.KeptQuarantinedItem(item.SourceID)
			if err != nil || err2 != nil || !held || after != reason || !kept {
				t.Fatalf("record or copy changed: held=%v reason=%q kept=%v %v %v", held, after, kept, err, err2)
			}
		})
	}
}

const (
	silenceStep  = 5 * time.Minute
	silenceSteps = 63 * 12 // 63 simulated hours
	buildSteps   = 5 * 12  // something happens every 5 h
)

// boundedSilence runs a check every 5 simulated minutes for 63 hours. before
// may change the world and returns the running build; every replayed item is
// given up again by that build at once.
//
// The first replay is at +6h, when the given-up item becomes stuck. min_age
// (6h) after it, at +12h, the CVE is still stuck by another item or by an item
// given up again at +6h, so the first error is exactly at +12h: the time to
// qualify again adds nothing. It repeats at each re-alert interval (12h).
func (f *unbriefedFixture) boundedSilence(before func(step int, at time.Time, conn *sql.DB) string) (replays int) {
	f.t.Helper()
	conn := f.conn()
	var errorsAt []time.Duration
	var first time.Duration
	m, running := (*UnbriefedCVEMonitor)(nil), ""
	for step := range silenceSteps + 1 {
		since := time.Duration(step) * silenceStep
		at := f.start.Add(since)
		if build := before(step, at, conn); build != running {
			running, m = build, f.replayMonitor(build)
		}
		f.log.Reset()
		if err := m.Check(context.Background(), at); err != nil {
			f.t.Fatal(err)
		}
		for _, line := range logLines(f.t, f.log.String()) {
			switch line["level"] {
			case "INFO":
				if replays == 0 {
					first = since
				}
				replays++
				id := line["source_id"].(string)
				f.regive(running, id, replayCVE)
				f.givenUpAt(conn, id, at)
			case "ERROR":
				errorsAt = append(errorsAt, since)
			}
		}
	}
	want := []time.Duration{12 * time.Hour, 24 * time.Hour, 36 * time.Hour, 48 * time.Hour, 60 * time.Hour}
	if first != 6*time.Hour || !slices.Equal(errorsAt, want) {
		f.t.Fatalf("first replay +%v, errors at %v, want +6h and %v", first, errorsAt, want)
	}
	return replays
}

func TestUnbriefedCVEReplay_BoundedSilenceAcrossBuilds(t *testing.T) { // modes 7, 8
	for name, tc := range map[string]struct {
		waiting bool // another item keeps the case stuck between the give-ups
		replays int
	}{
		"replayed by every build": {true, 12},
		// Stuck only min_age after each give-up, so replayed every 6h.
		"the given-up item alone": {false, 10},
	} {
		t.Run(name, func(t *testing.T) {
			f := newUnbriefedFixture(t)
			f.oneGivenUp(replayCVE)
			if tc.waiting {
				f.queue("src-d:waiting", "src-d", replayCVE+" four")
			}
			replays := f.boundedSilence(func(step int, at time.Time, conn *sql.DB) string {
				if step == 0 {
					f.givenUpAt(conn, "src-c:"+replayCVE, at)
				}
				return fmt.Sprintf("build-%d", 1+step/buildSteps)
			})
			if replays != tc.replays {
				t.Fatalf("%d replays, want %d", replays, tc.replays)
			}
		})
	}
}

func TestUnbriefedCVEReplay_BoundedSilenceAcrossItems(t *testing.T) { // modes 7, 8
	f := newUnbriefedFixture(t)
	f.reject("src-a:1", "src-a", replayCVE+" one")
	f.reject("src-b:1", "src-b", replayCVE+" two")
	replays := f.boundedSilence(func(step int, at time.Time, conn *sql.DB) string {
		if step%buildSteps == 0 {
			id := fmt.Sprintf("src-c:%02d", step/buildSteps)
			f.regive(earlierBuild, id, replayCVE)
			f.givenUpAt(conn, id, at)
		}
		return "build-1"
	})
	if replays != 13 {
		t.Fatalf("%d replays, want one per item", replays)
	}
}

func TestUnbriefedCVEReplay_AlertWaitsForTheAttempt(t *testing.T) { // modes 7, 8, 16
	f := newUnbriefedFixture(t)
	f.oneGivenUp(replayCVE)
	f.queue("src-d:waiting", "src-d", replayCVE+" four") // keeps the case stuck
	m := f.replayMonitor("build-1")
	for _, step := range []float64{7, 7.1, 10, 12.9} {
		if got := ofLevel(f.check(m, step), "ERROR"); len(got) != 0 {
			t.Fatalf("+%vh: alerted during the replay: %v", step, got)
		}
	}
	if state, _ := f.db.GetDigestState(unbriefedCVEStatePrefix + replayCVE); state != nil {
		t.Fatalf("a suppressed case stored an alert time: %+v", state)
	}
	// A second item replayed later does not move the time the alert counts from.
	f.giveUp("src-b:late", replayCVE)
	if got := f.check(m, 12.92); len(got) != 1 || got[0]["source_id"] != "src-b:late" {
		t.Fatalf("want only the replay of the second item: %v", got)
	}
	// The replayed item finished without a brief: the mark still counts.
	f.reject("src-c:"+replayCVE, "src-c", replayCVE+" two")
	if got := ofLevel(f.check(m, 12.95), "ERROR"); len(got) != 0 {
		t.Fatalf("alerted once the item was finished: %v", got)
	}
	if got := ofLevel(f.check(m, 13), "ERROR"); len(got) != 1 {
		t.Fatalf("no alert after MinAge: %v", got)
	}
}

func TestUnbriefedCVEReplay_WaitingDraftStopsReplay(t *testing.T) { // mode 4
	for _, created := range []float64{0, 6.9} {
		f := newUnbriefedFixture(t)
		f.oneGivenUp(replayCVE)
		f.queue("src-d:waiting", "src-d", replayCVE+" four")
		f.draftAt("held", storage.StatusPending, f.at(created), replayCVE)
		got := f.check(f.replayMonitor("build-1"), 7)
		if len(got) != 1 || got[0]["level"] != "ERROR" || len(f.pending()) != 0 || f.mark("src-c:"+replayCVE) != nil {
			t.Fatalf("draft created +%vh: %v, queued %v", created, got, f.pending())
		}
	}
	f := newUnbriefedFixture(t)
	f.oneGivenUp(replayCVE)
	f.draft("rejected", storage.StatusRejected, replayCVE)
	f.check(f.replayMonitor("build-1"), 7)
	if len(f.pending()) != 1 {
		t.Fatalf("a rejected draft stopped the replay: %v", f.pending())
	}
}

func TestUnbriefedCVEReplay_UnusableCopies(t *testing.T) { // mode 5
	old := time.Now().Add(-replayLookback - 24*time.Hour)
	for name, tc := range map[string]struct{ id, payload string }{
		"too old":              {"src-c:x", `{"SourceID":"src-c:x","Source":"src-c","Title":"` + replayCVE + `","PublishedAt":"` + old.Format(time.RFC3339) + `"}`},
		"updated too long ago": {"src-c:x", `{"SourceID":"src-c:x","Source":"src-c","Title":"` + replayCVE + `","UpdatedAt":"` + old.Format(time.RFC3339) + `"}`},
		"of another item":      {"src-c:x", `{"SourceID":"src-c:other","Source":"src-c","Title":"` + replayCVE + `"}`},
		"garbled":              {"src-c:x", `{"SourceID":`},
		"source not enabled":   {"off:x", `{"SourceID":"off:x","Source":"off","Title":"` + replayCVE + `"}`},
		"no copy":              {"src-c:x", ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newUnbriefedFixture(t)
			f.reject("src-a:1", "src-a", replayCVE+" one")
			f.reject("src-b:1", "src-b", replayCVE+" two")
			source, _, _ := strings.Cut(tc.id, ":")
			if tc.payload == "" {
				f.quarantine(tc.id, source, replayCVE+" three", "")
			} else {
				f.giveUpCopy(tc.id, source, replayCVE+" three", tc.payload)
			}
			got := f.check(f.replayMonitor("build-1"), 7)
			if len(got) != 1 || got[0]["level"] != "ERROR" || got[0]["item_states"] != "quarantined=1 seen=2" {
				t.Fatalf("want only the alert: %v", got)
			}
			if _, held, err := f.db.PipelineQuarantineReason(tc.id); err != nil || !held || len(f.pending()) != 0 || f.mark(tc.id) != nil {
				t.Fatalf("an unusable copy was used: held=%v queued=%v err=%v", held, f.pending(), err)
			}
		})
	}
}

// A replayed item waits for the next poll of the replay source; one that leaves
// the lookback until then is dropped by the runner.
func TestUnbriefedCVEReplay_PickupMargin(t *testing.T) { // mode 5
	for name, tc := range map[string]struct {
		inside time.Duration // how far inside the lookback the copy is at the check
		queued int
	}{
		"leaves the lookback before pickup": {replayPickup / 2, 0},
		"still inside at pickup":            {2 * replayPickup, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newUnbriefedFixture(t)
			f.reject("src-a:1", "src-a", replayCVE+" one")
			f.reject("src-b:1", "src-b", replayCVE+" two")
			f.giveUpCopy("src-c:x", "src-c", replayCVE+" three", itemPayload(t, scraper.RawItem{SourceID: "src-c:x", Source: "src-c", Title: replayCVE, Revision: "r1", PublishedAt: f.at(7).Add(tc.inside - replayLookback)}))
			f.check(f.replayMonitor("build-1"), 7)
			if p := f.pending(); len(p) != tc.queued {
				t.Fatalf("queued %v, want %d", p, tc.queued)
			}
		})
	}
}

func TestUnbriefedCVEReplay_SourceThatFetchesByID(t *testing.T) { // mode 5
	f := newUnbriefedFixture(t)
	f.reject("src-a:1", "src-a", replayCVE+" one")
	f.reject("src-b:1", "src-b", replayCVE+" two")
	f.giveUp("byid:x", replayCVE)
	f.check(f.replayMonitor("build-1"), 7)
	if p := f.pending(); len(p) != 1 || p[0] != "byid:x" {
		t.Fatalf("queued %v", p)
	}
}

func TestUnbriefedCVEReplay_UnfinishedRevision(t *testing.T) { // mode 6
	const id = "src-c:x"
	payload := `{"SourceID":"` + id + `","Source":"src-c","Title":"` + replayCVE + `","Revision":"r1"}`
	for name, seed := range map[string]func(f *unbriefedFixture) string{
		// Given up, then a newer revision arrived and is being processed.
		"newer revision": func(f *unbriefedFixture) string {
			f.giveUpCopy(id, "src-c", replayCVE+" three", payload)
			if err := f.db.CommitIngestion("src-c", time.Time{}, []storage.IngestionCandidate{{SourceID: id, Source: "src-c", Revision: "r2", Payload: payload}}); err != nil {
				f.t.Fatal(err)
			}
			return "r2"
		},
		// Given up, but the revision was not marked seen.
		"not marked seen": func(f *unbriefedFixture) string {
			f.ingest(id, "src-c", "r1", payload)
			if err := f.db.QuarantineGivenUpItem(id, "src-c", replayCVE+" three", "", "held by grounding", earlierBuild); err != nil {
				f.t.Fatal(err)
			}
			return "r1"
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newUnbriefedFixture(t)
			f.reject("src-a:1", "src-a", replayCVE+" one")
			f.reject("src-b:1", "src-b", replayCVE+" two")
			revision := seed(f)
			if err := f.db.PutProcessingCheckpoint(storage.ProcessingCheckpoint{SourceID: id, InputKey: "k", Payload: "{}", RetryAt: f.start.Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			got := f.check(f.replayMonitor("build-1"), 7)
			if len(got) != 1 || got[0]["level"] != "ERROR" || len(f.pending()) != 0 || f.mark(id) != nil {
				t.Fatalf("want only the alert: %v, queued %v", got, f.pending())
			}
			cp, err := f.db.GetProcessingCheckpoint(id)
			if err != nil || cp == nil {
				t.Fatalf("checkpoint gone: %v %v", cp, err)
			}
			queued, err := f.db.HasIngestionCandidate(id, revision)
			unfinished, err2 := f.db.HasUnfinishedRevision(id)
			if err != nil || err2 != nil || !queued || !unfinished {
				t.Fatalf("queue row changed: queued=%v unfinished=%v %v %v", queued, unfinished, err, err2)
			}
		})
	}
}

func TestUnbriefedCVEReplay_OnlyGivenUpItems(t *testing.T) { // mode 6
	f := newUnbriefedFixture(t)
	f.reject("src-a:1", "src-a", replayCVE+" one")
	f.queue("src-b:1", "src-b", replayCVE+" two")
	f.checkpoint("src-c:1", "src-c", replayCVE+" three")
	got := f.check(f.replayMonitor("build-1"), 7)
	if len(got) != 1 || got[0]["level"] != "ERROR" || len(f.pending()) != 0 {
		t.Fatalf("want only the alert: %v, queued %v", got, f.pending())
	}
}

func TestUnbriefedCVEReplay_Backlog(t *testing.T) { // mode 12
	f := newUnactivatedFixture(t)
	f.oneGivenUp(replayCVE)
	f.activateAt(3)
	if got := f.check(f.replayMonitor("build-1"), 7); len(got) != 0 || len(f.pending()) != 0 {
		t.Fatalf("backlog: %v, queued %v", got, f.pending())
	}
}

func TestUnbriefedCVEReplay_WritesNothing(t *testing.T) { // mode 13
	f := newUnbriefedFixture(t)
	f.oneGivenUp(replayCVE)
	id := "src-c:" + replayCVE
	unchanged := func(when string) {
		t.Helper()
		if _, held, _ := f.db.PipelineQuarantineReason(id); !held || len(f.pending()) != 0 || f.mark(id) != nil {
			t.Fatalf("%s wrote something", when)
		}
	}
	if listed, err := f.replayMonitor("build-1").Qualifying(context.Background(), f.at(7)); err != nil || len(listed) != 1 {
		t.Fatalf("listing: %v %v", listed, err)
	}
	unchanged("Qualifying")
	f.check(f.monitor(), 7) // no replay enabled
	unchanged("a check without replay")
	f.check(f.replayMonitor(""), 7.5)
	unchanged("a check without a build")
	off := false
	f.cfg.Enabled = &off
	f.check(f.replayMonitor("build-1"), 30)
	unchanged("a disabled check")
}

func TestUnbriefedCVEReplay_MarkStoreFails(t *testing.T) { // mode 9
	f := newUnbriefedFixture(t)
	f.oneGivenUp(replayCVE)
	conn, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Exec(`CREATE TRIGGER refuse_mark BEFORE INSERT ON digest_state WHEN NEW.digest_type LIKE '` + unbriefedCVEReplayedPrefix + `%' BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	m := f.replayMonitor("build-1")
	f.log.Reset()
	if err := m.Check(context.Background(), f.at(7)); err == nil {
		t.Fatal("a failed mark store was not returned")
	}
	// The CVE is reported in the same check all the same (mode 9).
	if !strings.Contains(f.log.String(), `"level":"ERROR","msg":"widely reported CVE has no published brief: `+replayCVE) {
		t.Fatalf("a failing replay step hid the alert: %q", f.log.String())
	}
	if state, err := f.db.GetDigestState(unbriefedCVEStatePrefix + replayCVE); err != nil || state == nil || !state.LastPublished.Equal(f.at(7)) {
		t.Fatalf("re-alert state not stored: %+v %v", state, err)
	}
	if err := m.Check(context.Background(), f.at(7.1)); err == nil {
		t.Fatal("a failed mark store was not returned again")
	}
	if _, held, _ := f.db.PipelineQuarantineReason("src-c:" + replayCVE); !held || len(f.pending()) != 0 {
		t.Fatalf("replayed without a mark: %v", f.pending())
	}
}

func TestUnbriefedCVEReplay_QueueWriteFails(t *testing.T) { // mode 9
	f := newUnbriefedFixture(t)
	first, second := replayCVE, "CVE-2099-0002"
	f.oneGivenUp(first)
	f.oneGivenUp(second)
	bad, good := "src-c:"+first, "src-c:"+second
	f.exec(f.conn(), `CREATE TRIGGER refuse_queue BEFORE INSERT ON replay_items WHEN NEW.source_id='`+bad+`' BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	f.log.Reset()
	if err := f.replayMonitor("build-1").Check(context.Background(), f.at(7)); err == nil {
		t.Fatal("a failed queue write was not returned")
	}
	got := logLines(t, f.log.String())
	if info, alerts := ofLevel(got, "INFO"), ofLevel(got, "ERROR"); len(info) != 1 || info[0]["source_id"] != good || len(alerts) != 1 || alerts[0]["cve"] != first {
		t.Fatalf("want the other item replayed and the failed CVE reported: %v", got)
	}
	if _, held, _ := f.db.PipelineQuarantineReason(bad); !held || f.mark(bad) != nil || !slices.Equal(f.pending(), []string{good}) {
		t.Fatalf("a failed queue write left something: held=%v mark=%+v queued=%v", held, f.mark(bad), f.pending())
	}
}

func alertedCVEs(lines []map[string]any) []string {
	var cves []string
	for _, l := range ofLevel(lines, "ERROR") {
		cves = append(cves, l["cve"].(string))
	}
	return cves
}

func TestUnbriefedCVEReplay_Bound(t *testing.T) { // mode 10
	f := newUnbriefedFixture(t)
	before, full, cut, after := "CVE-2099-0000", "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"
	f.threeSources(before)
	// Skipped, and first in the case: it does not count against the bound.
	f.giveUpAs("build-1", "src-c:-own", "src-c", full, "{}")
	f.oneGivenUp(full)
	for i := range unbriefedCVEMaxReplaysPerCheck - 1 {
		f.giveUp(fmt.Sprintf("src-c:%02d", i), full)
	}
	f.oneGivenUp(cut)
	f.threeSources(after)
	m := f.replayMonitor("build-1")
	got := f.check(m, 7)
	if n := len(ofLevel(got, "INFO")); n != unbriefedCVEMaxReplaysPerCheck || !slices.Equal(alertedCVEs(got), []string{before}) {
		t.Fatalf("first check: %d replays, alerts %v", n, alertedCVEs(got))
	}
	got = f.check(m, 7.1)
	if info := ofLevel(got, "INFO"); len(info) != 1 || info[0]["cve"] != cut || !slices.Equal(alertedCVEs(got), []string{after}) {
		t.Fatalf("second check: %v", got)
	}
}

func TestUnbriefedCVEReplay_RestAfterTheBound(t *testing.T) { // mode 10
	f := newUnbriefedFixture(t)
	f.oneGivenUp(replayCVE)
	for i := range 24 {
		f.giveUp(fmt.Sprintf("src-d:%02d", i), replayCVE)
	}
	m := f.replayMonitor("build-1")
	for i, want := range []int{10, 10, 5, 0} {
		if got := ofLevel(f.check(m, 7+float64(i)/12), "INFO"); len(got) != want {
			t.Fatalf("check %d replayed %d, want %d", i+1, len(got), want)
		}
	}
	if len(f.pending()) != 25 {
		t.Fatalf("queued %d, want 25", len(f.pending()))
	}
}

// cancelOnReplay cancels a context when the first replay is logged.
type cancelOnReplay struct {
	slog.Handler
	cancel context.CancelFunc
}

func (h cancelOnReplay) Handle(ctx context.Context, r slog.Record) error {
	if r.Level == slog.LevelInfo {
		h.cancel()
	}
	return h.Handler.Handle(ctx, r)
}

func TestUnbriefedCVEReplay_Cancelled(t *testing.T) { // mode 11
	f := newUnbriefedFixture(t)
	before, stopped, after := "CVE-2099-0000", "CVE-2099-0001", "CVE-2099-0002"
	f.threeSources(before)
	f.oneGivenUp(stopped)
	f.giveUp("src-c:second", stopped)
	f.threeSources(after)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := NewUnbriefedCVEMonitor(f.db, f.cfg, slog.New(cancelOnReplay{slog.NewJSONHandler(f.log, nil), cancel}))
	m.EnableReplay(replayRunner(), "build-1", replayPickup)
	f.log.Reset()
	if err := m.Check(ctx, f.at(7)); !errors.Is(err, context.Canceled) {
		t.Fatalf("want the cancellation, got %v", err)
	}
	got := logLines(t, f.log.String())
	if len(f.pending()) != 1 || !slices.Equal(alertedCVEs(got), []string{before}) {
		t.Fatalf("queued %v, alerts %v", f.pending(), alertedCVEs(got))
	}
}

func TestUnbriefedCVEReplay_BeyondTheReportLimit(t *testing.T) { // mode 14
	f := newUnbriefedFixture(t)
	for i := range unbriefedCVEMaxPerCheck {
		f.threeSources(fmt.Sprintf("CVE-2099-000%d", i+1))
	}
	f.oneGivenUp("CVE-2099-0009")
	got := f.check(f.replayMonitor("build-1"), 7)
	if len(ofLevel(got, "ERROR")) != unbriefedCVEMaxPerCheck || len(ofLevel(got, "INFO")) != 1 {
		t.Fatalf("the CVE after the report limit was not replayed: %v", got)
	}
}

func TestUnbriefedCVEReplay_ItemOfTwoCVEs(t *testing.T) { // modes 4, 15
	other := "CVE-2099-0002"
	both := replayCVE + " " + other
	for name, tc := range map[string]struct {
		drafted bool
		replays int
		alerts  []string
	}{
		"one replay, no alert for either":     {false, 1, nil},
		"a waiting draft of one CVE stops it": {true, 0, []string{replayCVE, other}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newUnbriefedFixture(t)
			f.reject("src-a:1", "src-a", both)
			f.reject("src-b:1", "src-b", both)
			f.giveUp("src-c:1", both)
			f.queue("src-d:1", "src-d", both) // keeps both stuck
			if tc.drafted {
				f.draft("held", storage.StatusPending, replayCVE)
			}
			got := f.check(f.replayMonitor("build-1"), 7)
			if len(ofLevel(got, "INFO")) != tc.replays || !slices.Equal(alertedCVEs(got), tc.alerts) || len(f.pending()) != tc.replays {
				t.Fatalf("got %v, queued %v", got, f.pending())
			}
		})
	}
}

// briefListing is a brief candidate that lists the CVEs.
func briefListing(cves ...string) string {
	return "title: x\ncves:\n  - " + strings.Join(cves, "\n  - ") + "\n"
}

// giveUpNaming gives an item up through the pipeline of an earlier build: the
// source delivered item, the brief lists listed.
func (f *unbriefedFixture) giveUpNaming(item scraper.RawItem, listed ...string) {
	f.t.Helper()
	item.Revision = "r1"
	f.ingest(item.SourceID, item.Source, "r1", itemPayload(f.t, item))
	if err := f.pipelineOf(earlierBuild).quarantineUngrounded(item, briefListing(listed...), &UngroundedBriefError{Attempts: 3}); err != nil {
		f.t.Fatal(err)
	}
}

// A queued item counts only for the CVEs its source item names itself.
func TestUnbriefedCVEReplay_CVEOnlyInTheRecord(t *testing.T) { // mode 17
	other := "CVE-2099-0002"
	for name, tc := range map[string]struct {
		title    string
		finished []string // further finished sources
		alerts   []string
	}{
		"the item is one of three sources":  {"A headline", []string{"src-a", "src-b"}, []string{replayCVE}},
		"the item is the only stuck one":    {"A headline", []string{"src-a", "src-b", "src-d"}, []string{replayCVE}},
		"one of two CVEs only in the brief": {"Flaw " + other, []string{"src-a", "src-b"}, []string{replayCVE, other}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newUnbriefedFixture(t)
			for _, source := range tc.finished {
				f.reject(source+":1", source, strings.Join(tc.alerts, " "))
			}
			listed := tc.alerts
			f.giveUpNaming(scraper.RawItem{SourceID: "src-c:x", Source: "src-c", Title: tc.title}, listed...)
			reason, _, err := f.db.PipelineQuarantineReason("src-c:x")
			if err != nil {
				t.Fatal(err)
			}
			kept, _, err := f.db.KeptQuarantinedItem("src-c:x")
			if err != nil {
				t.Fatal(err)
			}
			got := f.check(f.replayMonitor("build-1"), 7)
			if len(ofLevel(got, "INFO")) != 0 || !slices.Equal(alertedCVEs(got), tc.alerts) || len(f.pending()) != 0 || f.mark("src-c:x") != nil {
				t.Fatalf("want only the alerts %v: %v, queued %v", tc.alerts, got, f.pending())
			}
			after, held, err := f.db.PipelineQuarantineReason("src-c:x")
			keptAfter, _, err2 := f.db.KeptQuarantinedItem("src-c:x")
			if err != nil || err2 != nil || !held || after != reason || kept == "" || keptAfter != kept {
				t.Fatalf("record or copy changed: held=%v %q %q %v %v", held, after, keptAfter, err, err2)
			}
		})
	}
}

func TestUnbriefedCVEReplay_StillCountsAfterTheReplay(t *testing.T) { // mode 17
	for name, item := range map[string]scraper.RawItem{
		"CVE in the feed metadata": {Title: "A headline", Metadata: map[string]string{"cve": replayCVE}},
		"CVE in an advisory body":  {Title: "A headline", Content: "Fixes " + replayCVE, BodyCVEsAreSubjects: true},
	} {
		t.Run(name, func(t *testing.T) {
			item.SourceID, item.Source = "src-c:x", "src-c"
			f := newUnbriefedFixture(t)
			f.reject("src-a:1", "src-a", replayCVE+" one")
			f.reject("src-b:1", "src-b", replayCVE+" two")
			f.giveUpNaming(item, replayCVE)
			m := f.replayMonitor("build-1")
			if got := ofLevel(f.check(m, 7), "INFO"); len(got) != 1 {
				t.Fatalf("not replayed: %v", got)
			}
			cases, err := m.Qualifying(context.Background(), f.at(14))
			if err != nil {
				t.Fatal(err)
			}
			if len(cases) != 1 || cases[0].items != 3 || !slices.Contains(cases[0].sources, "src-c") || cases[0].states != "queued=1 seen=2" {
				t.Fatalf("the replayed item stopped counting: %v", cases)
			}
		})
	}
}

// A held rebuild whose record write was lost leaves the give-up record of an
// earlier run beside the checkpoint.
func TestUnbriefedCVEReplay_HeldCheckpointBesideAGiveUp(t *testing.T) { // mode 18
	f := newUnbriefedFixture(t)
	f.reject("src-a:1", "src-a", replayCVE+" one")
	f.reject("src-b:1", "src-b", replayCVE+" two")
	item := scraper.RawItem{SourceID: "src-c:x", Source: "src-c", Title: replayCVE}
	f.giveUpNaming(item, replayCVE)
	p := f.pipelineOf("build-1")
	item.Revision = "r2" // never queued
	state := processingCandidate{Item: item, RebuildDraftID: "d1", BriefYAML: "title: rebuilt", ReviewHold: true}
	if err := p.saveCandidate("k", state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := p.ensureDraftRebuildVisible(state); err != nil {
		t.Fatal(err)
	}
	got := f.check(f.replayMonitor("build-2"), 7)
	if len(ofLevel(got, "INFO")) != 0 || len(f.pending()) != 0 || f.mark(item.SourceID) != nil {
		t.Fatalf("a held item was replayed: %v, queued %v", got, f.pending())
	}
	if cp, err := f.db.GetProcessingCheckpoint(item.SourceID); err != nil || cp == nil {
		t.Fatalf("checkpoint gone: %v %v", cp, err)
	}
}
