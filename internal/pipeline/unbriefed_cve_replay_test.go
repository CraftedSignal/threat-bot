package pipeline

// The check replays a CVE's given-up items itself, from the copies kept with
// their quarantine, before it asks a human. The ways this can fail, written
// before the code; each is named at the test that covers it:
//
//	 1. loop: the same item is replayed every check, after a restart, or after
//	    it was given up again, by one build
//	 2. a new build replays it not at all, or more than once
//	 3. a replay while a draft waits (of any age): a second draft
//	 4. an unusable copy is queued (too old: the runner skips it and the item
//	    vanishes from the check; of another item; garbled; none; of a source
//	    not enabled), or the copy of a source that fetches by ID is not
//	 5. an item that is not given up (queued, saved mid-way, finished) is
//	    replayed
//	 6. the alert fires while the replay is under way
//	 7. the alert is suppressed for ever: the mark's time moves without a replay
//	 8. the alert waits only for given-up items, so it fires once the replayed
//	    one is queued or finished
//	 9. backlog is replayed
//	10. a disabled monitor, a monitor without replay, Qualifying (and with it
//	    `sources unbriefed-cves`) write something
//	11. a mark that cannot be stored is followed by a replay anyway
//	12. the cap does not hold, or the rest is never replayed
//	13. the limit on reports per check stops the replays of the CVEs after it
//	14. an item of two CVEs is replayed twice, or one of them alerts in the
//	    same check because it was judged before the other replayed the item
//	15. a suppressed CVE uses up a report slot or stores a re-alert time
//	16. an older copy is replayed over a queued revision that is not finished,
//	    or over an item held for review, deleting its checkpoint; a skipped
//	    item is marked
//	17. a failing replay step keeps the CVEs from being reported

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

const (
	replayCVE      = "CVE-2099-0001"
	replayLookback = 14 * 24 * time.Hour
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
	m.EnableReplay(replayRunner(), build)
	return m
}

// giveUpCopy quarantines an item the way the pipeline does: queued, held with
// its copy, then marked seen. The payload is what the source delivered.
func (f *unbriefedFixture) giveUpCopy(id, source, title, payload string) {
	f.t.Helper()
	if err := f.db.CommitIngestion(source, time.Time{}, []storage.IngestionCandidate{{SourceID: id, Source: source, Revision: "r1", Payload: payload}}); err != nil {
		f.t.Fatal(err)
	}
	f.quarantine(id, source, title, "")
	f.reject(id, source, title)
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

func TestUnbriefedCVEReplay_OncePerBuild(t *testing.T) { // modes 1, 2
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
	if mark := f.mark(id); mark == nil || mark.Period != "build-1" || !mark.LastPublished.Equal(f.at(7)) {
		t.Fatalf("mark %+v", mark)
	}

	// The build gives the item up again, and keeps a copy again.
	f.giveUp(id, replayCVE)
	for _, step := range []float64{7.1, 14, 20} {
		if got := ofLevel(f.check(f.replayMonitor("build-1"), step), "INFO"); len(got) != 0 {
			t.Fatalf("+%vh: one build replayed twice: %v", step, got)
		}
	}
	if mark := f.mark(id); !mark.LastPublished.Equal(f.at(7)) {
		t.Fatalf("the mark moved without a replay: %v", mark.LastPublished)
	}
	m := f.replayMonitor("build-2")
	if got := ofLevel(f.check(m, 27), "INFO"); len(got) != 1 {
		t.Fatalf("a new build did not replay: %v", got)
	}
	f.giveUp(id, replayCVE)
	if got := ofLevel(f.check(m, 40), "INFO"); len(got) != 0 {
		t.Fatalf("the new build replayed twice: %v", got)
	}
}

func TestUnbriefedCVEReplay_AlertWaitsForTheAttempt(t *testing.T) { // modes 6, 7, 8, 15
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
	// The replayed item finished without a brief: the mark still counts.
	f.reject("src-c:"+replayCVE, "src-c", replayCVE+" two")
	if got := ofLevel(f.check(m, 12.95), "ERROR"); len(got) != 0 {
		t.Fatalf("alerted once the item was finished: %v", got)
	}
	if got := ofLevel(f.check(m, 13), "ERROR"); len(got) != 1 {
		t.Fatalf("no alert after MinAge: %v", got)
	}
}

func TestUnbriefedCVEReplay_WaitingDraftStopsReplay(t *testing.T) { // mode 3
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

func TestUnbriefedCVEReplay_UnusableCopies(t *testing.T) { // mode 4
	old := time.Now().Add(-replayLookback - 24*time.Hour)
	for name, tc := range map[string]struct{ id, payload string }{
		"too old":            {"src-c:x", `{"SourceID":"src-c:x","Source":"src-c","PublishedAt":"` + old.Format(time.RFC3339) + `"}`},
		"of another item":    {"src-c:x", `{"SourceID":"src-c:other","Source":"src-c"}`},
		"garbled":            {"src-c:x", `{"SourceID":`},
		"source not enabled": {"off:x", `{"SourceID":"off:x","Source":"off"}`},
		"no copy":            {"src-c:x", ""},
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

func TestUnbriefedCVEReplay_SourceThatFetchesByID(t *testing.T) { // mode 4
	f := newUnbriefedFixture(t)
	f.reject("src-a:1", "src-a", replayCVE+" one")
	f.reject("src-b:1", "src-b", replayCVE+" two")
	f.giveUp("byid:x", replayCVE)
	f.check(f.replayMonitor("build-1"), 7)
	if p := f.pending(); len(p) != 1 || p[0] != "byid:x" {
		t.Fatalf("queued %v", p)
	}
}

func TestUnbriefedCVEReplay_UnfinishedRevision(t *testing.T) { // mode 16
	const id = "src-c:x"
	payload := `{"SourceID":"` + id + `","Source":"src-c","Revision":"r1"}`
	for name, seed := range map[string]func(f *unbriefedFixture) string{
		// Given up, then a newer revision arrived and is being processed.
		"newer revision": func(f *unbriefedFixture) string {
			f.giveUpCopy(id, "src-c", replayCVE+" three", payload)
			if err := f.db.CommitIngestion("src-c", time.Time{}, []storage.IngestionCandidate{{SourceID: id, Source: "src-c", Revision: "r2", Payload: payload}}); err != nil {
				f.t.Fatal(err)
			}
			return "r2"
		},
		// Held for review: a quarantine record, and the revision is not seen.
		"held for review": func(f *unbriefedFixture) string {
			if err := f.db.CommitIngestion("src-c", time.Time{}, []storage.IngestionCandidate{{SourceID: id, Source: "src-c", Revision: "r1", Payload: payload}}); err != nil {
				f.t.Fatal(err)
			}
			f.quarantine(id, "src-c", replayCVE+" three", "")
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

func TestUnbriefedCVEReplay_OnlyGivenUpItems(t *testing.T) { // mode 5
	f := newUnbriefedFixture(t)
	f.reject("src-a:1", "src-a", replayCVE+" one")
	f.queue("src-b:1", "src-b", replayCVE+" two")
	f.checkpoint("src-c:1", "src-c", replayCVE+" three")
	got := f.check(f.replayMonitor("build-1"), 7)
	if len(got) != 1 || got[0]["level"] != "ERROR" || len(f.pending()) != 0 {
		t.Fatalf("want only the alert: %v, queued %v", got, f.pending())
	}
}

func TestUnbriefedCVEReplay_Backlog(t *testing.T) { // mode 9
	f := newUnactivatedFixture(t)
	f.oneGivenUp(replayCVE)
	f.activateAt(3)
	if got := f.check(f.replayMonitor("build-1"), 7); len(got) != 0 || len(f.pending()) != 0 {
		t.Fatalf("backlog: %v, queued %v", got, f.pending())
	}
}

func TestUnbriefedCVEReplay_WritesNothing(t *testing.T) { // mode 10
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
	off := false
	f.cfg.Enabled = &off
	f.check(f.replayMonitor("build-1"), 30)
	unchanged("a disabled check")
}

func TestUnbriefedCVEReplay_MarkStoreFails(t *testing.T) { // modes 11, 17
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
	// The CVE is reported in the same check all the same (mode 17).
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

func TestUnbriefedCVEReplay_Cap(t *testing.T) { // mode 12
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

func TestUnbriefedCVEReplay_BeyondTheReportLimit(t *testing.T) { // mode 13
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

func TestUnbriefedCVEReplay_ItemOfTwoCVEs(t *testing.T) { // mode 14
	f := newUnbriefedFixture(t)
	other := "CVE-2099-0002"
	both := replayCVE + " " + other
	f.reject("src-a:1", "src-a", both)
	f.reject("src-b:1", "src-b", both)
	f.giveUp("src-c:1", both)
	f.queue("src-d:1", "src-d", both) // keeps both stuck
	// The first CVE has a waiting draft, so only the second may replay.
	f.draft("held", storage.StatusPending, replayCVE)
	got := f.check(f.replayMonitor("build-1"), 7)
	if len(ofLevel(got, "INFO")) != 1 || len(ofLevel(got, "ERROR")) != 0 {
		t.Fatalf("want one replay and no alert: %v", got)
	}
}
