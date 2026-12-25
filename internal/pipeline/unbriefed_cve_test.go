package pipeline

// Isolation tests for the unbriefed-CVE check, against a scratch SQLite
// database seeded only through the storage layer. The failure modes, written
// before the code:
//
//  1. three sources, none published, one stuck item -> one error
//  2. an approved brief lists the CVE -> none (a pending draft is no cover)
//  3. only a roundup brief lists it -> none
//  4. every item deliberately rejected (seen) -> none
//  5. only two distinct sources -> none
//  6. the stuck item is younger than MinAge -> none
//  7. alerted within RealertInterval -> no repeat; after it -> repeat
//  8. restart between ticks -> still no repeat inside the interval
//  9. one item names two CVEs -> each is judged on its own
// 10. one source, several items -> one source
// 11. CVE-lookalike garbage -> ignored
// 12. disabled -> nothing queried, nothing logged
//  a. three sources mention the CVE only in their body -> none
//  b. metadata cve/cves and BodyCVEsAreSubjects items count
//  c. a quarantined item counts through its brief's cves; non-brief output is ignored
//  d. a fresh queued item among seen ones -> none; still unfinished MinAge later -> alert
//  e. all seen + a pending draft older than MinAge -> alert with held_drafts; rejected or approved -> none
//  f. activation baseline: older evidence never alerts, newer does, survives restart
//  g. eight qualifying CVEs -> five lines, then three
//  h. the command lists what baseline and re-alert suppress, and writes nothing
//  i. a stuck item and a pending draft younger than MinAge -> the alert names the draft:
//     it is what the operator acts on, and "no held draft" sends them looking elsewhere.
//     With more drafts than a line names, the newest are named. A young draft beside an
//     old one does not hide that the old one makes the CVE stuck
//  j. an operator replays a quarantined item -> it counts as queued while the replay
//     waits, never as missing (the CVE keeps its sources), then by what happened since,
//     not as quarantined for good; a second quarantine stores its own reason; the
//     quarantine of every other item stays
//
// Time is moved by the check's clock, never by editing rows.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

type unbriefedFixture struct {
	t     *testing.T
	db    *storage.DB
	path  string
	log   *bytes.Buffer
	start time.Time
	cfg   config.UnbriefedCVEConfig
}

// newUnbriefedFixture activates the check an hour before the seeded evidence,
// so tests that are not about the baseline see none of it.
func newUnbriefedFixture(t *testing.T) *unbriefedFixture {
	t.Helper()
	f := newUnactivatedFixture(t)
	f.activateAt(-1)
	return f
}

func newUnactivatedFixture(t *testing.T) *unbriefedFixture {
	t.Helper()
	path := t.TempDir() + "/bot.db"
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &unbriefedFixture{t: t, db: db, path: path, log: &bytes.Buffer{}, start: time.Now(), cfg: config.UnbriefedCVEConfig{}.WithDefaults()}
}

func (f *unbriefedFixture) at(hours float64) time.Time {
	return f.start.Add(time.Duration(hours * float64(time.Hour)))
}

func (f *unbriefedFixture) activateAt(hours float64) {
	f.t.Helper()
	if err := f.db.SaveDigestState(unbriefedCVEActivatedKey, f.at(hours), "activated"); err != nil {
		f.t.Fatal(err)
	}
}

func (f *unbriefedFixture) monitor() *UnbriefedCVEMonitor {
	return NewUnbriefedCVEMonitor(f.db, f.cfg, slog.New(slog.NewJSONHandler(f.log, nil)))
}

// check runs one check as if hoursLater hours had passed since seeding.
func (f *unbriefedFixture) check(m *UnbriefedCVEMonitor, hoursLater float64) []map[string]any {
	f.t.Helper()
	f.log.Reset()
	if err := m.Check(context.Background(), f.at(hoursLater)); err != nil {
		f.t.Fatalf("check failed: %v", err)
	}
	return logLines(f.t, f.log.String())
}

// logLines parses the JSON log lines of a check.
func logLines(t *testing.T, log string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line is not JSON: %q", line)
		}
		out = append(out, rec)
	}
	return out
}

func (f *unbriefedFixture) queueItem(item scraper.RawItem) {
	f.t.Helper()
	item.Revision = "r1"
	payload, err := json.Marshal(item)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.db.CommitIngestion(item.Source, time.Time{}, []storage.IngestionCandidate{{SourceID: item.SourceID, Source: item.Source, Revision: "r1", Payload: string(payload)}}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *unbriefedFixture) queue(id, source, title string) {
	f.queueItem(scraper.RawItem{SourceID: id, Source: source, Title: title})
}

func (f *unbriefedFixture) checkpoint(id, source, title string) {
	f.t.Helper()
	f.queue(id, source, title)
	if err := f.db.PutProcessingCheckpoint(storage.ProcessingCheckpoint{SourceID: id, InputKey: "k", Payload: "{}", RetryAt: f.start.Add(time.Hour)}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *unbriefedFixture) quarantine(id, source, title, raw string) {
	f.t.Helper()
	if err := f.db.QuarantinePipelineItem(id, source, title, raw, "held by grounding"); err != nil {
		f.t.Fatal(err)
	}
}

// reject records an item the pipeline finished without a brief.
func (f *unbriefedFixture) reject(id, source, title string) {
	f.t.Helper()
	if err := f.db.MarkSeenRevision(id, source, title, "r1"); err != nil {
		f.t.Fatal(err)
	}
}

// draft stores a draft with the status listing cves and indexes it for each.
func (f *unbriefedFixture) draft(id, status string, cves ...string) {
	f.t.Helper()
	f.draftAt(id, status, f.start, cves...)
}

func (f *unbriefedFixture) draftAt(id, status string, created time.Time, cves ...string) {
	f.t.Helper()
	list := ""
	for _, c := range cves {
		list += "  - " + c + "\n"
	}
	if err := f.db.CreateDraft(&storage.Draft{ID: id, Status: status, Source: "x", BriefYAML: "title: t\ncves:\n" + list, CreatedAt: created}); err != nil {
		f.t.Fatal(err)
	}
	for _, c := range cves {
		if err := f.db.IndexContent(&storage.ContentIndexEntry{CVEID: c, TitleHash: id + c, DraftID: id, SourceID: id + c, Source: "x", CreatedAt: f.start}); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *unbriefedFixture) publish(id string, cves ...string) {
	f.draft(id, storage.StatusApproved, cves...)
}

// threeSources seeds the base case: two finished items and one still queued.
func (f *unbriefedFixture) threeSources(cve string) {
	f.reject("a1-"+cve, "src-a", "Exploit for "+cve)
	f.reject("b1-"+cve, "src-b", cve+" under attack")
	f.queue("c1-"+cve, "src-c", "Details on "+cve)
}

const testCVE = "CVE-2026-145930"

func TestUnbriefedCVE_AlertsOnceWithStory(t *testing.T) { // mode 1
	f := newUnbriefedFixture(t)
	f.threeSources(testCVE)
	f.checkpoint("d1", "src-d", "Another "+testCVE)
	f.quarantine("e1", "src-e", testCVE+" exploited", "")
	f.queueItem(scraper.RawItem{SourceID: "x1", Source: "exploit-db", Title: "PoC " + testCVE})
	got := f.check(f.monitor(), 7)
	if len(got) != 1 {
		t.Fatalf("want one log line, got %v", got)
	}
	r := got[0]
	if r["level"] != "ERROR" || r["msg"] != "widely reported CVE has no published brief: "+testCVE ||
		r["error_class"] != "unbriefed_cve" || r["source"] != "exploit-db,src-a,src-b,src-c,src-d,src-e" ||
		r["cve"] != testCVE || r["distinct_sources"] != float64(6) || r["items"] != float64(6) ||
		r["item_states"] != "queued=2 checkpointed=1 quarantined=1 seen=2" || r["age_hours"] != float64(7) ||
		r["public_exploit"] != true {
		t.Fatalf("unexpected line: %v", r)
	}
	if _, ok := r["held_drafts"]; ok {
		t.Fatalf("no draft is held: %v", r)
	}
	if _, err := time.Parse(time.RFC3339, r["first_seen"].(string)); err != nil {
		t.Fatalf("first_seen: %v", err)
	}
	if ids := strings.Split(r["source_item_ids"].(string), ","); len(ids) != 5 {
		t.Fatalf("item ids: %v", r["source_item_ids"])
	}
}

func TestUnbriefedCVE_PublishedBriefSilences(t *testing.T) { // mode 2
	f := newUnbriefedFixture(t)
	f.threeSources(testCVE)
	f.publish("brief-1", testCVE)
	if got := f.check(f.monitor(), 7); len(got) != 0 {
		t.Fatalf("covered CVE alerted: %v", got)
	}
}

func TestUnbriefedCVE_RoundupCoverage(t *testing.T) { // mode 3
	f := newUnbriefedFixture(t)
	f.threeSources(testCVE)
	f.publish("roundup-december", "CVE-2026-100001", testCVE, "CVE-2026-100002")
	if got := f.check(f.monitor(), 7); len(got) != 0 {
		t.Fatalf("roundup-covered CVE alerted: %v", got)
	}
}

func TestUnbriefedCVE_IndexRowWithoutListedCVEDoesNotCover(t *testing.T) { // mode 3, boundary
	f := newUnbriefedFixture(t)
	f.threeSources(testCVE)
	f.publish("corrected", "CVE-2026-100001")
	if err := f.db.IndexContent(&storage.ContentIndexEntry{CVEID: testCVE, TitleHash: "stale", DraftID: "corrected", SourceID: "s", Source: "x", CreatedAt: f.start}); err != nil {
		t.Fatal(err)
	}
	if got := f.check(f.monitor(), 7); len(got) != 1 {
		t.Fatalf("a brief that no longer lists the CVE must not cover it: %v", got)
	}
}

func TestUnbriefedCVE_AllRejectedIsEditorial(t *testing.T) { // mode 4
	f := newUnbriefedFixture(t)
	f.reject("a1", "src-a", testCVE+" one")
	f.reject("b1", "src-b", testCVE+" two")
	f.reject("c1", "src-c", testCVE+" three")
	if got := f.check(f.monitor(), 7); len(got) != 0 {
		t.Fatalf("deliberate rejections alerted: %v", got)
	}
}

func TestUnbriefedCVE_NeedsMinSources(t *testing.T) { // mode 5
	f := newUnbriefedFixture(t)
	f.queue("a1", "src-a", testCVE)
	f.queue("b1", "src-b", testCVE)
	if got := f.check(f.monitor(), 7); len(got) != 0 {
		t.Fatalf("two sources alerted: %v", got)
	}
}

func TestUnbriefedCVE_NeedsMinAge(t *testing.T) { // mode 6
	f := newUnbriefedFixture(t)
	f.threeSources(testCVE)
	m := f.monitor()
	if got := f.check(m, 5.5); len(got) != 0 {
		t.Fatalf("young CVE alerted: %v", got)
	}
	if got := f.check(m, 6.5); len(got) != 1 {
		t.Fatalf("aged CVE did not alert: %v", got)
	}
}

func TestUnbriefedCVE_RealertInterval(t *testing.T) { // mode 7
	f := newUnbriefedFixture(t)
	f.threeSources(testCVE)
	m := f.monitor()
	for _, step := range []struct {
		hours float64
		want  int
	}{{7, 1}, {8, 0}, {18.5, 0}, {19.5, 1}, {20, 0}} {
		if got := f.check(m, step.hours); len(got) != step.want {
			t.Fatalf("at +%vh want %d lines, got %v", step.hours, step.want, got)
		}
	}
}

func TestUnbriefedCVE_StopsAfterWindow(t *testing.T) { // window end
	f := newUnbriefedFixture(t)
	f.threeSources(testCVE)
	if got := f.check(f.monitor(), 80); len(got) != 0 {
		t.Fatalf("items older than the window alerted: %v", got)
	}
}

func TestUnbriefedCVE_RestartKeepsInterval(t *testing.T) { // mode 8
	f := newUnbriefedFixture(t)
	f.threeSources(testCVE)
	if got := f.check(f.monitor(), 7); len(got) != 1 {
		t.Fatalf("first check: %v", got)
	}
	if got := f.check(f.monitor(), 9); len(got) != 0 { // a new monitor, as after a restart
		t.Fatalf("restart repeated the alert: %v", got)
	}
	if got := f.check(f.monitor(), 20); len(got) != 1 {
		t.Fatalf("no repeat after the interval: %v", got)
	}
}

func TestUnbriefedCVE_TwoCVEsInOneItemAreIndependent(t *testing.T) { // mode 9
	f := newUnbriefedFixture(t)
	other := "CVE-2026-145931"
	f.queue("a1", "src-a", testCVE+" and "+other)
	f.queue("b1", "src-b", "Both "+testCVE+" "+other)
	f.queue("c1", "src-c", "Pair "+testCVE+" with "+other)
	f.publish("brief", testCVE)
	got := f.check(f.monitor(), 7)
	if len(got) != 1 || got[0]["cve"] != other {
		t.Fatalf("want one alert for %s only: %v", other, got)
	}
}

func TestUnbriefedCVE_OneSourceManyItemsIsOneSource(t *testing.T) { // mode 10
	f := newUnbriefedFixture(t)
	for i := 0; i < 4; i++ {
		f.queue(fmt.Sprintf("a%d", i), "src-a", fmt.Sprintf("%s part %d", testCVE, i))
	}
	f.queue("b1", "src-b", testCVE)
	if got := f.check(f.monitor(), 7); len(got) != 0 {
		t.Fatalf("two sources with five items alerted: %v", got)
	}
	f.queue("c1", "src-c", testCVE)
	got := f.check(f.monitor(), 7)
	if len(got) != 1 || got[0]["distinct_sources"] != float64(3) || got[0]["items"] != float64(6) {
		t.Fatalf("want 3 sources / 6 items: %v", got)
	}
}

func TestUnbriefedCVE_IgnoresLookalikes(t *testing.T) { // mode 11
	f := newUnbriefedFixture(t)
	f.queue("a1", "src-a", "CVE-2026-123 too short")
	f.queue("b1", "src-b", "CVE-26-1234567 bad year")
	f.queue("c1", "src-c", "CVE-20266-1234 bad year")
	f.queue("d1", "src-d", "CVE 2026 1234 spaced")
	if got := f.check(f.monitor(), 7); len(got) != 0 {
		t.Fatalf("lookalikes alerted: %v", got)
	}
}

func TestUnbriefedCVE_DisabledDoesNothing(t *testing.T) { // mode 12 / i
	f := newUnbriefedFixture(t)
	f.threeSources(testCVE)
	off := false
	f.cfg.Enabled = &off
	m := f.monitor()
	_ = f.db.Close() // any query now fails, so a query would surface as an error
	f.log.Reset()
	if err := m.Check(context.Background(), f.at(7)); err != nil || f.log.Len() != 0 {
		t.Fatalf("disabled check did work: err=%v log=%q", err, f.log.String())
	}
}

func TestUnbriefedCVE_BodyMentionsDoNotCount(t *testing.T) { // a
	f := newUnbriefedFixture(t)
	for i, src := range []string{"src-a", "src-b", "src-c"} {
		f.queueItem(scraper.RawItem{SourceID: fmt.Sprint("m", i), Source: src, Title: "Weekly news", Content: "among others, " + testCVE + " was mentioned"})
	}
	if got := f.check(f.monitor(), 7); len(got) != 0 {
		t.Fatalf("body mentions alerted: %v", got)
	}
}

func TestUnbriefedCVE_MetadataAndSubjectBodiesCount(t *testing.T) { // b
	f := newUnbriefedFixture(t)
	f.queueItem(scraper.RawItem{SourceID: "m1", Source: "src-a", Title: "Advisory", Metadata: map[string]string{"cve": testCVE}})
	f.queueItem(scraper.RawItem{SourceID: "m2", Source: "src-b", Title: "Advisory", Metadata: map[string]string{"cves": "CVE-2026-000001, " + testCVE}})
	f.queueItem(scraper.RawItem{SourceID: "m3", Source: "src-c", Title: "Advisory", Content: "fixes " + testCVE, BodyCVEsAreSubjects: true})
	got := f.check(f.monitor(), 7)
	if len(got) != 1 || got[0]["cve"] != testCVE || got[0]["distinct_sources"] != float64(3) {
		t.Fatalf("want one alert from metadata and subject body: %v", got)
	}
}

func TestUnbriefedCVE_QuarantineCountsThroughBriefCVEs(t *testing.T) { // c
	f := newUnbriefedFixture(t)
	brief := "title: t\ncves:\n  - " + testCVE + "\n"
	f.quarantine("q1", "src-a", "No id here", brief)
	f.quarantine("q2", "src-b", "Nor here", "cves:\n  - id: "+testCVE+"\n")
	f.quarantine("q3", "src-c", "Nor here", "this: is: [not a brief")
	f.quarantine("q4", "src-d", "Plain", "free text, not yaml mapping")
	f.quarantine("q5", "src-e", testCVE+" in the title", "")
	got := f.check(f.monitor(), 7)
	if len(got) != 1 || got[0]["distinct_sources"] != float64(3) || got[0]["source"] != "src-a,src-b,src-e" {
		t.Fatalf("want three quarantined sources and no error from garbage: %v", got)
	}
}

func TestUnbriefedCVE_FreshItemAmongSeenWaitsMinAge(t *testing.T) { // d
	f := newUnbriefedFixture(t)
	f.threeSources(testCVE)
	m := f.monitor()
	if got := f.check(m, 1); len(got) != 0 {
		t.Fatalf("a fresh unfinished item alerted: %v", got)
	}
	if got := f.check(m, 7); len(got) != 1 {
		t.Fatalf("the item still unfinished after MinAge did not alert: %v", got)
	}
}

func TestUnbriefedCVE_HeldDraft(t *testing.T) { // e
	for _, tc := range []struct {
		status string
		want   int
	}{{storage.StatusPending, 1}, {storage.StatusRejected, 0}, {storage.StatusApproved, 0}} {
		f := newUnbriefedFixture(t)
		f.reject("a1", "src-a", testCVE+" one")
		f.reject("b1", "src-b", testCVE+" two")
		f.reject("c1", "src-c", testCVE+" three")
		f.draft("held-1", tc.status, testCVE)
		got := f.check(f.monitor(), 7)
		if len(got) != tc.want {
			t.Fatalf("%s draft: want %d lines, got %v", tc.status, tc.want, got)
		}
		if tc.want == 1 && (got[0]["held_drafts"] != "held-1" || got[0]["item_states"] != "seen=3") {
			t.Fatalf("held draft not reported: %v", got[0])
		}
	}
	f := newUnbriefedFixture(t) // a draft younger than MinAge is not yet held
	f.reject("a1", "src-a", testCVE+" one")
	f.reject("b1", "src-b", testCVE+" two")
	f.reject("c1", "src-c", testCVE+" three")
	f.draft("young", storage.StatusPending, testCVE)
	if got := f.check(f.monitor(), 2); len(got) != 0 {
		t.Fatalf("a young draft alerted: %v", got)
	}
}

func TestUnbriefedCVE_NamesADraftYoungerThanMinAge(t *testing.T) { // i
	f := newUnbriefedFixture(t)
	f.reject("a1", "src-a", testCVE+" one")
	f.reject("b1", "src-b", testCVE+" two")
	f.quarantine("c1", "src-c", testCVE+" three", "")
	f.draftAt("young", storage.StatusPending, f.at(6), testCVE)
	got := f.check(f.monitor(), 7)
	if len(got) != 1 || got[0]["held_drafts"] != "young" || got[0]["item_states"] != "quarantined=1 seen=2" {
		t.Fatalf("the draft that waits for the operator is not named: %v", got)
	}

	f = newUnbriefedFixture(t) // more drafts than a line names: the newest are named
	f.reject("a1", "src-a", testCVE+" one")
	f.reject("b1", "src-b", testCVE+" two")
	f.quarantine("c1", "src-c", testCVE+" three", "")
	for _, id := range []string{"old1", "old2", "old3"} {
		f.draft(id, storage.StatusPending, testCVE)
	}
	f.draftAt("young", storage.StatusPending, f.at(6), testCVE)
	if got := f.check(f.monitor(), 7); len(got) != 1 || got[0]["held_drafts"] != "young,old1,old2" {
		t.Fatalf("the newest draft fell off the list: %v", got)
	}

	f = newUnbriefedFixture(t) // every item finished: the old draft alone makes it stuck
	f.reject("a1", "src-a", testCVE+" one")
	f.reject("b1", "src-b", testCVE+" two")
	f.reject("c1", "src-c", testCVE+" three")
	f.draft("old", storage.StatusPending, testCVE)
	f.draftAt("young", storage.StatusPending, f.at(6), testCVE)
	if got := f.check(f.monitor(), 7); len(got) != 1 || got[0]["held_drafts"] != "young,old" {
		t.Fatalf("a young draft beside an old one hid the stuck CVE: %v", got)
	}
}

func TestUnbriefedCVE_ReplayResetsTheQuarantine(t *testing.T) { // j
	f := newUnbriefedFixture(t)
	f.reject("a1", "src-a", testCVE+" one")
	f.reject("b1", "src-b", testCVE+" two")
	f.quarantine("c1", "src-c", testCVE+" three", "")
	f.quarantine("d1", "src-d", testCVE+" four", "") // keeps the CVE stuck throughout
	f.quarantine("other", "src-c", "an item nobody replays", "")
	m := f.monitor()
	states := func(when string) string {
		t.Helper()
		got, err := m.Qualifying(context.Background(), f.at(7))
		if err != nil || len(got) != 1 {
			t.Fatalf("%s: want the CVE listed once, got %v %v", when, got, err)
		}
		line := got[0].String()
		return line[strings.Index(line, "distinct_sources="):strings.Index(line, " source_item_ids=")]
	}
	if got := states("before the replay"); !strings.Contains(got, "distinct_sources=4 items=4") || !strings.HasSuffix(got, "item_states=quarantined=2 seen=2") {
		t.Fatalf("before the replay: %s", got)
	}

	item, err := json.Marshal(scraper.RawItem{SourceID: "c1", Source: "src-c", Title: testCVE + " three"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.QueueReplay("src-c", "c1", string(item)); err != nil {
		t.Fatal(err)
	}
	if got := states("while the replay waits"); !strings.Contains(got, "distinct_sources=4 items=4") || !strings.HasSuffix(got, "item_states=queued=1 quarantined=1 seen=2") {
		t.Fatalf("a replayed item is missing or still quarantined while its replay waits: %s", got)
	}
	if _, ok, err := f.db.PipelineQuarantineReason("other"); err != nil || !ok {
		t.Fatalf("the replay of one item removed the quarantine of another: %v %v", ok, err)
	}

	// The replayed item finished without a brief. Its replay row stays until
	// the replay source next polls, and must not keep it counted as queued.
	f.reject("c1", "src-c", testCVE+" three")
	if got := states("after the replay finished"); !strings.Contains(got, "distinct_sources=4 items=4") || !strings.HasSuffix(got, "item_states=quarantined=1 seen=3") {
		t.Fatalf("an item that was replayed and finished does not count as finished: %s", got)
	}

	if err := f.db.QueueReplay("src-c", "c1", string(item)); err != nil {
		t.Fatal(err)
	}
	if err := f.db.QuarantinePipelineItem("c1", "src-c", testCVE+" three", "", "held again, for another reason"); err != nil {
		t.Fatal(err)
	}
	if reason, ok, err := f.db.PipelineQuarantineReason("c1"); err != nil || !ok || reason != "held again, for another reason" {
		t.Fatalf("the quarantine after a replay shows an earlier reason: %q %v %v", reason, ok, err)
	}
}

func TestUnbriefedCVE_ActivationBaseline(t *testing.T) { // f
	f := newUnactivatedFixture(t)
	f.threeSources(testCVE) // evidence that predates activation
	m := f.monitor()
	if got := f.check(m, 7); len(got) != 0 { // first check: activates at +7h
		t.Fatalf("the first check alerted about the backlog: %v", got)
	}
	if got := f.check(m, 30); len(got) != 0 { // long after the re-alert interval
		t.Fatalf("backlog alerted after activation: %v", got)
	}
	g := newUnactivatedFixture(t)
	g.threeSources(testCVE)
	g.activateAt(-2) // activation precedes the evidence
	if got := g.check(g.monitor(), 7); len(got) != 1 {
		t.Fatalf("a CVE first reported after activation did not alert: %v", got)
	}
	h := newUnactivatedFixture(t)
	h.threeSources(testCVE)
	h.check(h.monitor(), 1) // activates at +1h, after the evidence
	h.check(h.monitor(), 7) // a new monitor on the same database
	if got := h.check(h.monitor(), 20); len(got) != 0 {
		t.Fatalf("a restart reset the activation time: %v", got)
	}
	stored, err := h.db.GetDigestState(unbriefedCVEActivatedKey)
	if err != nil || stored == nil || !stored.LastPublished.Equal(h.at(1)) {
		t.Fatalf("activation time was not kept: %+v %v", stored, err)
	}
}

func TestUnbriefedCVE_AtMostFivePerCheck(t *testing.T) { // g
	f := newUnbriefedFixture(t)
	for i := 0; i < 8; i++ {
		f.threeSources(fmt.Sprintf("CVE-2026-30000%d", i))
	}
	m := f.monitor()
	first := f.check(m, 7)
	second := f.check(m, 7.1)
	third := f.check(m, 7.2)
	if len(first) != 5 || len(second) != 3 || len(third) != 0 {
		t.Fatalf("want 5, 3, 0 lines, got %d, %d, %d", len(first), len(second), len(third))
	}
	seen := map[any]bool{}
	for _, r := range append(first, second...) {
		seen[r["cve"]] = true
	}
	if len(seen) != 8 {
		t.Fatalf("a CVE was reported twice or never: %v", seen)
	}
}

func TestUnbriefedCVE_MostSourcesFirst(t *testing.T) { // g, order
	f := newUnbriefedFixture(t)
	for i := 0; i < 6; i++ {
		f.threeSources(fmt.Sprintf("CVE-2026-40000%d", i))
	}
	big := "CVE-2026-499999"
	for i := 0; i < 5; i++ {
		f.queue(fmt.Sprintf("big%d", i), fmt.Sprintf("big-src-%d", i), big)
	}
	if got := f.check(f.monitor(), 7); len(got) != 5 || got[0]["cve"] != big {
		t.Fatalf("the CVE with the most sources must come first: %v", got)
	}
}

func TestUnbriefedCVE_CommandListingIgnoresBaselineAndRealert(t *testing.T) { // h
	f := newUnactivatedFixture(t)
	f.threeSources(testCVE)
	f.activateAt(3) // after the evidence: the baseline suppresses it
	m := f.monitor()
	if got := f.check(m, 7); len(got) != 0 {
		t.Fatalf("baseline did not suppress: %v", got)
	}
	before, _ := f.db.GetDigestState(unbriefedCVEActivatedKey)
	listed, err := m.Qualifying(context.Background(), f.at(7))
	if err != nil || len(listed) != 1 || listed[0].CVE() != testCVE {
		t.Fatalf("listing: %v %v", listed, err)
	}
	if state, _ := f.db.GetDigestState("unbriefed-cve:" + testCVE); state != nil {
		t.Fatalf("listing wrote alert state: %+v", state)
	}
	if after, _ := f.db.GetDigestState(unbriefedCVEActivatedKey); after == nil || !after.LastPublished.Equal(before.LastPublished) {
		t.Fatalf("listing changed the activation time")
	}
	// the re-alert interval suppresses a repeat, the listing still shows it
	g := newUnbriefedFixture(t)
	g.threeSources(testCVE)
	gm := g.monitor()
	if got := g.check(gm, 7); len(got) != 1 {
		t.Fatalf("setup: %v", got)
	}
	if got := g.check(gm, 8); len(got) != 0 {
		t.Fatalf("setup repeat: %v", got)
	}
	if listed, err := gm.Qualifying(context.Background(), g.at(8)); err != nil || len(listed) != 1 {
		t.Fatalf("listing must ignore the re-alert interval: %v %v", listed, err)
	}
	disabled := false
	g.cfg.Enabled = &disabled
	if listed, err := g.monitor().Qualifying(context.Background(), g.at(8)); err != nil || len(listed) != 1 {
		t.Fatalf("listing must work when disabled: %v %v", listed, err)
	}
}
