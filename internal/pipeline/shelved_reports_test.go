package pipeline

// A report that the publication checks set aside was the end of its
// vulnerability: nobody is told about it, and a later version of its source was
// held "for an editor" because a brief existed, one that no reader had ever
// seen. In two weeks 276 CVEs ended that way, 20 of them critical. The ways the
// way out can fail, written before the code:
//
//	 1. a changed source is held although its brief was never public
//	 2. a version that is held already stays held
//	 3. a brief that is public, or about to be, is thrown away
//	 4. what a person decided or corrected, or what is being corrected, is
//	    thrown away
//	 5. an old vulnerability reaches subscribers as news
//	 6. a source that was downgraded or withdrawn gets a report
//	 7. nothing starts an unchanged source again, or it starts without end
//	 8. the restarts crowd out the day's work or ask NVD too often
//	 9. one source that cannot be read stops the others
//	10. a source that cannot be asked for one item, as all but NVD, never gets
//	    its second chance, or gets only one; or the copy kept for it brings back
//	    a record that NVD has withdrawn, or a report that is public

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/google/uuid"
)

const (
	shelvedSourceID = "nvd:CVE-2026-4242"
	shelvedYAML     = recoveryBase + "cves: [CVE-2026-4242]\n"
)

// shelvedPublisher knows which briefs are public.
type shelvedPublisher struct {
	heldCorrectionTestPublisher
	public []string
}

func (p *shelvedPublisher) PublishedBriefs() (map[string][]string, error) {
	briefs := make(map[string][]string)
	for _, id := range p.public {
		briefs[id] = nil
	}
	return briefs, nil
}

// shelvedFixture is a database with the brief of an NVD record that was set
// aside before publication, and a pipeline whose model only notes what it is
// asked.
type shelvedFixture struct {
	t      *testing.T
	path   string
	db     *storage.DB
	pub    *shelvedPublisher
	p      *Pipeline
	asked  []string     // stage and source of each model call
	log    bytes.Buffer // of the periodic check
	source scraper.RawItem
}

// notingLLM notes each call and answers none.
type notingLLM struct {
	noopLLM
	f *shelvedFixture
}

func (m notingLLM) note(ctx context.Context) error {
	call := llm.CallMetadataFromContext(ctx)
	m.f.asked = append(m.f.asked, call.Stage+" "+call.SourceID)
	return errors.New("the scripted model answers nothing")
}

func (m notingLLM) GenerateJSON(ctx context.Context, _, _ string, _ any) error { return m.note(ctx) }
func (m notingLLM) GenerateStructured(ctx context.Context, _, _ string, _ *llm.Schema, _ any) error {
	return m.note(ctx)
}

func newShelvedFixture(t *testing.T) *shelvedFixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "shelved.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	f := &shelvedFixture{t: t, path: path, db: db, pub: &shelvedPublisher{}}
	f.source = scraper.RawItem{
		SourceID: shelvedSourceID, Source: "nvd", PublishedAt: time.Now().Add(-48 * time.Hour), UpdatedAt: time.Now().Add(-48 * time.Hour),
		Title:    "CVE-2026-4242 — WidgetServer permits attachment deletion through an administrator rename operation.",
		URL:      "https://nvd.nist.gov/vuln/detail/CVE-2026-4242",
		Content:  "WidgetServer permits attachment deletion through an administrator rename operation. A crafted rename request removes the attachments of other users.\nCVSS v3.1 Base Score: 8.1",
		Metadata: map[string]string{"cve": "CVE-2026-4242", "cvss": "8.1"}, Enriched: true,
	}
	f.p = New(Config{DB: db, Publisher: f.pub, AutoPublish: true, QualityThreshold: 1, RetryBackoff: -time.Second, Logger: quietLogger(), LLMClient: notingLLM{f: f}})
	offlineCVELookups(f.p)
	if err := db.CreateDraft(f.draft("held")); err != nil {
		t.Fatal(err)
	}
	if err := db.IndexContent(&storage.ContentIndexEntry{CVEID: "CVE-2026-4242", DraftID: "held", SourceID: shelvedSourceID, Source: "nvd",
		SourceURLHash: sourceURLHashesForRawItem(f.source)[0], ContentHash: NormalizeContentHash(f.source.Title, f.source.Content), CreatedAt: time.Now().Add(-47 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkSeenRevision(shelvedSourceID, "nvd", f.source.Title, f.source.ContentRevision()); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *shelvedFixture) draft(id string) *storage.Draft {
	return &storage.Draft{ID: id, Status: storage.StatusPending, Source: "nvd", SourceIDs: `["` + shelvedSourceID + `"]`, BriefYAML: shelvedYAML, Score: 5,
		ValidationNotes: `["` + storage.EditorialHoldNotePrefix + heldCorrectionResponseFinding + `"]`, CreatedAt: time.Now().Add(-47 * time.Hour)}
}

// revised is a later version of the source with another text.
func (f *shelvedFixture) revised() scraper.RawItem {
	item := f.source
	item.Content = strings.ReplaceAll(item.Content, "an administrator rename", "an unauthenticated rename")
	item.UpdatedAt = time.Now()
	return item
}

func (f *shelvedFixture) round(items ...scraper.RawItem) {
	f.t.Helper()
	if err := f.p.Process(context.Background(), items); err != nil {
		f.t.Fatal(err)
	}
}

// sqlite changes the stored data where nothing in the bot offers it.
func (f *shelvedFixture) sqlite(query string, args ...any) {
	f.t.Helper()
	conn, err := sql.Open("sqlite", f.path)
	if err != nil {
		f.t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Exec(query, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *shelvedFixture) status(id string) string {
	f.t.Helper()
	return mustDraft(f.t, f.db, id).Status
}

// startedOver reports whether the source went to the model as new work and the
// old brief is out of the way.
func (f *shelvedFixture) startedOver() bool {
	f.t.Helper()
	_, held, err := f.db.PipelineQuarantineReason(shelvedSourceID)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.status("held") == storage.StatusRejected && len(f.asked) > 0 && !held
}

func TestChangedSourceOfANeverPublishedBriefStartsOver(t *testing.T) {
	f := newShelvedFixture(t)
	f.round(f.revised())
	if !f.startedOver() {
		t.Fatalf("draft=%s model calls=%v: want the brief nobody saw replaced by a new one", f.status("held"), f.asked)
	}
	if reason := mustDraft(t, f.db, "held").RejectReason; !strings.Contains(reason, "set aside before publication") {
		t.Fatalf("the rejected brief does not say why: %q", reason)
	}
}

// The versions that came before this rule are held already, with a saved hold
// that refers to the brief.
func TestHeldVersionOfANeverPublishedBriefStartsOver(t *testing.T) {
	f := newShelvedFixture(t)
	if err := f.p.processItem(context.Background(), f.revised()); err != nil {
		t.Fatal(err)
	}
	if _, held, _ := f.db.PipelineQuarantineReason(shelvedSourceID); !held || len(f.asked) != 0 {
		t.Fatalf("the fixture does not hold the changed version: held=%v asked=%v", held, f.asked)
	}
	f.round(f.revised())
	if !f.startedOver() {
		t.Fatalf("draft=%s model calls=%v: want the held version started over", f.status("held"), f.asked)
	}
}

// An unchanged source comes again only when it is replayed, by the service or
// by `sources replay`, which used to end as a duplicate of the brief set aside.
func TestReplayedSourceOfANeverPublishedBriefStartsOver(t *testing.T) {
	f := newShelvedFixture(t)
	if err := f.db.QueueReplay("nvd", shelvedSourceID, "{}"); err != nil {
		t.Fatal(err)
	}
	f.round(f.source)
	if !f.startedOver() {
		t.Fatalf("draft=%s model calls=%v: want the replayed source started over", f.status("held"), f.asked)
	}
}

func TestDowngradedSourceOfANeverPublishedBriefGetsNoReport(t *testing.T) {
	f := newShelvedFixture(t)
	downgraded := f.revised()
	downgraded.CorroborationOnly = true
	f.round(downgraded)
	if f.status("held") != storage.StatusRejected || len(f.asked) != 0 {
		t.Fatalf("draft=%s model calls=%v: want the brief gone and none written", f.status("held"), f.asked)
	}
	if seen, err := f.db.HasSeenRevision(shelvedSourceID, downgraded.ContentRevision()); err != nil || !seen {
		t.Fatalf("the downgrade is not finished: seen=%v err=%v", seen, err)
	}
}

// briefInUse lists what keeps a brief from being thrown away.
var briefInUse = map[string]func(f *shelvedFixture, item *scraper.RawItem){
	"an update published it": func(f *shelvedFixture, _ *scraper.RawItem) {
		f.sqlite(`UPDATE drafts SET update_count = 1 WHERE id = 'held'`)
	},
	"its publication is queued": func(f *shelvedFixture, _ *scraper.RawItem) {
		f.pub.fail = true
		f.sqlite(`INSERT INTO publication_intents (draft_id, brief_yaml, created_at) VALUES ('held', ?, ?)`, shelvedYAML, time.Now())
	},
	"nothing holds it": func(f *shelvedFixture, _ *scraper.RawItem) {
		f.sqlite(`UPDATE drafts SET validation_notes = '[]' WHERE id = 'held'`)
	},
	"a person decided on it": func(f *shelvedFixture, _ *scraper.RawItem) {
		f.sqlite(`UPDATE drafts SET reviewed_at = ? WHERE id = 'held'`, time.Now())
	},
	"a person corrected it": func(f *shelvedFixture, _ *scraper.RawItem) {
		f.sqlite(`INSERT INTO draft_editorial_corrections (draft_id, draft_status, brief_id, operator, reason, previous_yaml, revised_yaml, previous_update_count, revised_update_count, backup_path, corrected_at)
			VALUES ('held', 'pending', 'brief-canonical-widget', 'operator', 'typo', 'a', 'b', 0, 0, '-', ?)`, time.Now())
	},
	"a correction of it is under way": func(f *shelvedFixture, _ *scraper.RawItem) {
		sum := strings.Repeat("a", 64)
		f.sqlite(`INSERT INTO held_corrections (id, draft_id, brief_id, snapshot_sha256, evidence_sha256, source_id, subjects, payload, state, created_ms, updated_ms)
			VALUES ('c', 'held', 'brief-canonical-widget', ?, ?, 'nvd:CVE-2026-4242', '[]', '{}', 'waiting', 1, 1)`, sum, sum)
	},
	"the vulnerability is no news": func(f *shelvedFixture, item *scraper.RawItem) {
		item.PublishedAt = time.Now().Add(-editorialHoldReleaseWindow - time.Hour)
	},
	"the bot does not publish": func(f *shelvedFixture, _ *scraper.RawItem) {
		f.p.autoPublish = false
	},
}

func TestBriefIsKeptWhenItsSourceChanges(t *testing.T) {
	cases := maps.Clone(briefInUse)
	cases["its brief is public"] = func(f *shelvedFixture, _ *scraper.RawItem) {
		f.pub.public = []string{"brief-canonical-widget"}
	}
	for name, prepare := range cases {
		t.Run(name, func(t *testing.T) {
			f := newShelvedFixture(t)
			item := f.revised()
			prepare(f, &item)
			if err := f.p.Process(context.Background(), []scraper.RawItem{item}); err != nil && !f.pub.fail {
				t.Fatal(err)
			}
			if got := f.status("held"); got != storage.StatusPending || len(f.asked) != 0 {
				t.Fatalf("draft=%s model calls=%v: want the brief kept and the changed source held", got, f.asked)
			}
			if _, held, err := f.db.PipelineQuarantineReason(shelvedSourceID); err != nil || !held {
				t.Fatalf("the changed source is not held: %v", err)
			}
		})
	}
}

// A restart asks the source for the same text. Where the brief would stay, it
// would only end as a duplicate of it.
func TestBriefInUseDoesNotStartAgain(t *testing.T) {
	for name, prepare := range briefInUse {
		t.Run(name, func(t *testing.T) {
			f := newShelvedFixture(t)
			nvd := f.nvd()
			item := f.source
			prepare(f, &item)
			nvd.items[shelvedSourceID] = item
			f.wantCheck("build-1", nvd, time.Now())
		})
	}
}

// NVD revises records for their status and references alone. Such a revision
// is finished without work, also for a brief that was set aside.
func TestBriefIsKeptWhenOnlyTheRecordsStatusChanges(t *testing.T) {
	f := newShelvedFixture(t)
	item := f.source
	item.UpdatedAt = time.Now()
	item.Metadata = map[string]string{"cve": "CVE-2026-4242", "cvss": "8.1", "vuln_status": "Modified", "reference_url_1": "https://vendor.example/advisory"}
	if item.ContentRevision() == f.source.ContentRevision() {
		t.Fatal("the fixture is no new revision")
	}
	f.round(item)
	if got := f.status("held"); got != storage.StatusPending || len(f.asked) != 0 {
		t.Fatalf("draft=%s model calls=%v: want the brief kept and no work", got, f.asked)
	}
	if seen, err := f.db.HasSeenRevision(shelvedSourceID, item.ContentRevision()); err != nil || !seen {
		t.Fatalf("the revision is not finished: seen=%v err=%v", seen, err)
	}
}

// heldRebuild saves the hold of another source that wanted to rewrite the brief.
func (f *shelvedFixture) heldRebuild() scraper.RawItem {
	f.t.Helper()
	other := f.revised()
	other.SourceID, other.Source, other.URL = "ghsa:GHSA-aaaa-bbbb-cccc", "ghsa", "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"
	other.Revision = other.ContentRevision()
	state := processingCandidate{Item: other, AttemptID: "attempt", RebuildDraftID: "held"}
	if err := f.p.holdDraftRebuild(f.p.processingInputKey(other), state, "candidate", "needs a person"); err != nil {
		f.t.Fatal(err)
	}
	return other
}

func (f *shelvedFixture) isHeld(sourceID string) bool {
	f.t.Helper()
	_, held, err := f.db.PipelineQuarantineReason(sourceID)
	if err != nil {
		f.t.Fatal(err)
	}
	return held
}

// What another source wanted to change in the brief waits for a person. With
// the brief gone, nobody can decide it any more, and it waited for good.
func TestHoldOfAnotherSourceEndsWithTheBrief(t *testing.T) {
	f := newShelvedFixture(t)
	other := f.heldRebuild()
	f.round(other)
	if !f.isHeld(other.SourceID) || len(f.asked) != 0 {
		t.Fatalf("the fixture does not hold the other source: asked=%v", f.asked)
	}
	f.round(f.revised())
	f.asked = nil
	f.round(other)
	if f.isHeld(other.SourceID) || len(f.asked) == 0 || !strings.HasSuffix(f.asked[0], other.SourceID) {
		t.Fatalf("held=%v asked=%v: want the other source processed as new", f.isHeld(other.SourceID), f.asked)
	}
}

func TestHoldOfAnotherSourceStaysWhenAPersonRejectsTheBrief(t *testing.T) {
	f := newShelvedFixture(t)
	other := f.heldRebuild()
	if err := f.db.UpdateDraftStatus("held", storage.StatusRejected, "not relevant"); err != nil {
		t.Fatal(err)
	}
	f.round(other)
	if !f.isHeld(other.SourceID) || len(f.asked) != 0 {
		t.Fatalf("held=%v asked=%v: want a person's decision kept", f.isHeld(other.SourceID), f.asked)
	}
}

// Another source with news about the vulnerability is not the brief's own.
func TestBriefIsKeptWhenAnotherSourceReports(t *testing.T) {
	f := newShelvedFixture(t)
	other := f.revised()
	other.SourceID, other.Source, other.URL = "ghsa:GHSA-aaaa-bbbb-cccc", "ghsa", "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"
	f.round(other)
	if got := f.status("held"); got != storage.StatusPending {
		t.Fatalf("draft=%s: another source threw the brief away", got)
	}
}

// shelvedNVD answers by ID and lists what it published, as NVD does, and notes
// what it is asked.
type shelvedNVD struct {
	replayTestSource
	items    map[string]scraper.RawItem
	down     map[string]bool
	asked    []string
	listed   int // how often it was asked for its list
	listDown bool
	// onFetch is what happens while the source is read.
	onFetch func()
}

func (s *shelvedNVD) FetchItems(_ context.Context, ids []string) ([]scraper.RawItem, error) {
	var found []scraper.RawItem
	for _, id := range ids {
		s.asked = append(s.asked, id)
		if s.onFetch != nil {
			s.onFetch()
		}
		if s.down[id] {
			return nil, errors.New("503 service unavailable")
		}
		if item, ok := s.items[id]; ok {
			found = append(found, item)
		}
	}
	return found, nil
}

func (s *shelvedNVD) ItemsSince(_ context.Context, since time.Time) ([]scraper.RawItem, error) {
	s.listed++
	if s.listDown {
		return nil, errors.New("503 no list available")
	}
	var found []scraper.RawItem
	for _, item := range s.items {
		if !item.PublishedAt.Before(since) {
			found = append(found, item)
		}
	}
	return found, nil
}

// nvd knows the source of the fixture and of each further brief set aside.
func (f *shelvedFixture) nvd() *shelvedNVD {
	return &shelvedNVD{replayTestSource: replayTestSource{"nvd"}, items: map[string]scraper.RawItem{shelvedSourceID: f.source}, down: map[string]bool{}}
}

// record adds another NVD record.
func (f *shelvedFixture) record(nvd *shelvedNVD, cve string) scraper.RawItem {
	item := f.source
	item.SourceID, item.Title = "nvd:"+cve, strings.ReplaceAll(item.Title, "CVE-2026-4242", cve)
	item.Metadata = map[string]string{"cve": cve, "cvss": "8.1"}
	nvd.items[item.SourceID] = item
	return item
}

// shelve adds the brief of another NVD record that was set aside hours ago.
func (f *shelvedFixture) shelve(nvd *shelvedNVD, cve string, hours int) string {
	f.t.Helper()
	item := f.record(nvd, cve)
	id := item.SourceID
	draft := f.draft("held-" + cve)
	draft.SourceIDs, draft.CreatedAt = `["`+id+`"]`, time.Now().Add(-time.Duration(hours)*time.Hour)
	draft.BriefYAML = strings.ReplaceAll(draft.BriefYAML, "CVE-2026-4242", cve)
	if err := f.db.CreateDraft(draft); err != nil {
		f.t.Fatal(err)
	}
	if err := f.db.MarkSeenRevision(id, "nvd", item.Title, item.ContentRevision()); err != nil {
		f.t.Fatal(err)
	}
	return id
}

// check lets a build start reports again and returns the replays it queued.
func (f *shelvedFixture) check(build string, nvd *shelvedNVD, at time.Time) (queued []string, failed bool) {
	f.t.Helper()
	return f.run(f.monitor(build, nvd), at)
}

func (f *shelvedFixture) monitor(build string, nvd *shelvedNVD) *UnbriefedCVEMonitor {
	runner := scraper.NewRunner(nil, quietLogger(), replayLookback)
	runner.RegisterWithInterval(nvd, time.Hour)
	runner.RegisterWithInterval(replayTestSource{"unit42"}, time.Hour)
	m := NewUnbriefedCVEMonitor(f.db, config.UnbriefedCVEConfig{}, slog.New(slog.NewJSONHandler(&f.log, nil)))
	m.EnableReplay(runner, build, replayPickup)
	if f.p.autoPublish {
		m.EnableRestarts()
	}
	return m
}

func (f *shelvedFixture) run(m *UnbriefedCVEMonitor, at time.Time) (queued []string, failed bool) {
	f.t.Helper()
	f.sqlite(`DELETE FROM replay_items`)
	m.nextRun = at
	m.Run(context.Background(), at)
	for m.running.Load() {
		time.Sleep(time.Millisecond)
	}
	replays, err := f.db.PendingReplays(time.Time{})
	if err != nil {
		f.t.Fatal(err)
	}
	var ids []string
	for _, raw := range replays {
		var item scraper.RawItem
		if err := json.Unmarshal([]byte(raw), &item); err != nil {
			f.t.Fatal(err)
		}
		ids = append(ids, item.SourceID)
	}
	slices.Sort(ids)
	return ids, m.failing.Load()
}

func (f *shelvedFixture) wantCheck(build string, nvd *shelvedNVD, at time.Time, want ...string) {
	f.t.Helper()
	got, failed := f.check(build, nvd, at)
	if failed {
		f.t.Fatalf("the check failed:\n%s", f.log.String())
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		f.t.Fatalf("build %s started %v again, want %v (NVD was asked for %v)", build, got, want, nvd.asked)
	}
}

// Only other code, prompts or models can bring another result from an unchanged
// source, so each build starts a report again once.
func TestReportSetAsideStartsAgainOncePerBuild(t *testing.T) {
	f := newShelvedFixture(t)
	nvd, now := f.nvd(), time.Now()
	f.wantCheck("build-1", nvd, now, shelvedSourceID)
	// The new run ends the same way.
	if err := f.db.MarkSeenRevision(shelvedSourceID, "nvd", f.source.Title, f.source.ContentRevision()); err != nil {
		t.Fatal(err)
	}
	f.wantCheck("build-1", nvd, now.Add(6*time.Minute))
	if len(nvd.asked) != 1 {
		t.Fatalf("the same build asked NVD again: %v", nvd.asked)
	}
	f.wantCheck("build-2", nvd, now.Add(12*time.Minute), shelvedSourceID)
}

// The whole way: the check queues the source, the round throws the old brief
// away and the source is new work.
func TestReportStartedAgainReplacesItsBrief(t *testing.T) {
	f := newShelvedFixture(t)
	f.wantCheck("build-1", f.nvd(), time.Now(), shelvedSourceID)
	f.round(f.source)
	if !f.startedOver() {
		t.Fatalf("draft=%s model calls=%v", f.status("held"), f.asked)
	}
}

func TestFewReportsStartAgainAtATimeNewestFirst(t *testing.T) {
	for _, listDown := range []bool{false, true} {
		t.Run(fmt.Sprintf("NVD's list is down=%v", listDown), func(t *testing.T) {
			f := newShelvedFixture(t) // set aside 47 hours ago
			nvd, now := f.nvd(), time.Now()
			nvd.listDown = listDown
			var ids []string
			for i := range shelvedRestartsPerCheck + 1 {
				ids = append(ids, f.shelve(nvd, fmt.Sprintf("CVE-2026-500%d", i), i+1))
			}
			for i, want := range [][]string{ids[:shelvedRestartsPerCheck], {shelvedSourceID, ids[shelvedRestartsPerCheck]}} {
				if got, _ := f.check("build-1", nvd, now.Add(time.Duration(i)*6*time.Minute)); !slices.Equal(got, want) {
					t.Fatalf("check %d started %v again, want %v", i+1, got, want)
				}
			}
		})
	}
}

// Each costs model calls, also when its source is not asked for it.
func TestFewGivenUpReportsStartAgainAtATime(t *testing.T) {
	f := newShelvedFixture(t)
	f.discarded()
	for i := range shelvedRestartsPerCheck + 1 {
		item := f.source
		item.SourceID = fmt.Sprintf("nvd:CVE-2026-500%d", i)
		f.giveUp(item, "build-0")
	}
	nvd, now := f.nvd(), time.Now()
	delete(nvd.items, shelvedSourceID)
	for i, want := range []int{shelvedRestartsPerCheck, 1, 0} {
		if got, failed := f.check("build-1", nvd, now.Add(time.Duration(i)*6*time.Minute)); failed || len(got) != want {
			t.Fatalf("check %d started %v again, failed=%v, want %d", i+1, got, failed, want)
		}
	}
}

// NVD answers few requests in a row, also about records it no longer has.
func TestFewSourcesAreAskedAtATime(t *testing.T) {
	f := newShelvedFixture(t)
	nvd := f.nvd()
	for i := range shelvedRestartsPerCheck {
		delete(nvd.items, f.shelve(nvd, fmt.Sprintf("CVE-2026-500%d", i), i+1))
	}
	f.wantCheck("build-1", nvd, time.Now())
	if len(nvd.asked) != shelvedRestartsPerCheck {
		t.Fatalf("one check asked NVD for %v, want %d requests", nvd.asked, shelvedRestartsPerCheck)
	}
}

// A report about an old vulnerability would reach subscribers as news.
func TestOldOrWithdrawnVulnerabilityDoesNotStartAgain(t *testing.T) {
	f := newShelvedFixture(t)
	nvd, now := f.nvd(), time.Now()
	withdrawn := f.shelve(nvd, "CVE-2026-5001", 1)
	delete(nvd.items, withdrawn)
	old := nvd.items[shelvedSourceID]
	old.PublishedAt = now.Add(-editorialHoldReleaseWindow - time.Hour)
	nvd.items[shelvedSourceID] = old
	f.wantCheck("build-1", nvd, now)
	f.wantCheck("build-1", nvd, now.Add(6*time.Minute))
	if len(nvd.asked) != 2 {
		t.Fatalf("want each asked about once, got %v", nvd.asked)
	}
	// The old one only gets older. The other may be back.
	f.wantCheck("build-2", nvd, now.Add(12*time.Minute))
	if !slices.Equal(nvd.asked[2:], []string{withdrawn}) {
		t.Fatalf("want the next build to ask only about %s, got %v", withdrawn, nvd.asked[2:])
	}
}

// The places of a check are for requests and model calls. On 2 January 2027 old
// reports that were set aside last took them, while a fresh one with the highest
// score waited behind them.
func TestReportThatCostsNothingTakesNoPlace(t *testing.T) {
	f := newShelvedFixture(t) // set aside 47 hours ago
	now := time.Now()
	for i := range shelvedRestartsPerCheck {
		old := f.source
		old.SourceID = fmt.Sprintf("nvd:CVE-2026-500%d", i)
		old.PublishedAt = now.Add(-editorialHoldReleaseWindow - time.Hour)
		f.giveUp(old, "build-0")
	}
	f.wantCheck("build-1", f.nvd(), now, shelvedSourceID)
}

func TestUnreachableSourceDoesNotStopTheOtherRestarts(t *testing.T) {
	f := newShelvedFixture(t)
	nvd, now := f.nvd(), time.Now()
	failing := f.shelve(nvd, "CVE-2026-5001", 1)
	nvd.down[failing] = true
	got, failed := f.check("build-1", nvd, now)
	if !failed || !slices.Equal(got, []string{shelvedSourceID}) || !strings.Contains(f.log.String(), "503 service unavailable") {
		t.Fatalf("queued %v, failed=%v: want the reachable one queued and the failure logged", got, failed)
	}
	nvd.down[failing] = false
	f.wantCheck("build-1", nvd, now.Add(6*time.Minute))
	f.wantCheck("build-1", nvd, now.Add(2*time.Hour), failing)
}

// A later version that is queued is handled by the round that reaches it.
func TestReportWithAQueuedVersionIsNotReplayed(t *testing.T) {
	f := newShelvedFixture(t)
	nvd := f.nvd()
	f.arrives(f.revised())
	f.wantCheck("build-1", nvd, time.Now())
	if len(nvd.asked) != 0 {
		t.Fatalf("NVD was asked for a queued version: %v", nvd.asked)
	}
}

// arrives queues a version of a source, as a poll does.
func (f *shelvedFixture) arrives(item scraper.RawItem) {
	f.t.Helper()
	payload, err := json.Marshal(item)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.db.CommitIngestion(item.Source, time.Time{}, []storage.IngestionCandidate{{SourceID: item.SourceID, Source: item.Source, Revision: item.ContentRevision(), Payload: string(payload)}}); err != nil {
		f.t.Fatal(err)
	}
}

// Reading a source can take a minute, and the main loop works meanwhile. A
// replay would throw away what it has done for a version that came in.
func TestVersionThatArrivesWhileItsSourceIsReadIsNotReplaced(t *testing.T) {
	f := newShelvedFixture(t)
	nvd, revised := f.nvd(), f.revised()
	revised.Revision = revised.ContentRevision()
	nvd.onFetch = func() {
		f.arrives(revised)
		if err := f.p.saveCandidate(f.p.processingInputKey(revised), processingCandidate{Item: revised, AttemptID: "paid"}, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	f.wantCheck("build-1", nvd, time.Now())
	if cp, err := f.db.GetProcessingCheckpoint(shelvedSourceID); err != nil || cp == nil {
		t.Fatalf("the work on the new version is lost: %v", err)
	}
}

// A person has decided that the report is not wanted.
func TestReportAPersonRejectedDoesNotStartAgain(t *testing.T) {
	for name, prepare := range map[string]func(f *shelvedFixture){
		"its check could not be completed": func(f *shelvedFixture) { f.openReview() },
		"its check gave up":                func(f *shelvedFixture) { f.giveUp(f.source, "build-0") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newShelvedFixture(t)
			prepare(f)
			if err := f.db.UpdateDraftStatus("held", storage.StatusRejected, "not relevant"); err != nil {
				t.Fatal(err)
			}
			f.wantCheck("build-1", f.nvd(), time.Now())
		})
	}
}

// The fact check gave the item up. Another build may judge it otherwise, also
// when a single source reports the vulnerability.
func TestGivenUpItemStartsAgainWithAnotherBuild(t *testing.T) {
	f := newShelvedFixture(t)
	f.discarded()
	f.giveUp(f.source, "build-1")
	f.wantCheck("build-1", f.nvd(), time.Now())
	f.wantCheck("build-2", f.nvd(), time.Now(), shelvedSourceID)
}

// discarded rejects the brief as a round does when its source comes again.
func (f *shelvedFixture) discarded() {
	f.t.Helper()
	if err := f.db.UpdateDraftStatus("held", storage.StatusRejected, shelvedReason); err != nil {
		f.t.Fatal(err)
	}
}

// giveUp ends a source as the fact check of a build does that refuses every
// brief of it.
func (f *shelvedFixture) giveUp(item scraper.RawItem, build string) {
	f.t.Helper()
	f.arrives(item)
	if err := f.db.QuarantineGivenUpItem(item.SourceID, "nvd", item.Title, "", "held by grounding", build); err != nil {
		f.t.Fatal(err)
	}
	if err := f.db.MarkSeenRevision(item.SourceID, "nvd", item.Title, item.ContentRevision()); err != nil {
		f.t.Fatal(err)
	}
}

// openReview ends the source as a fact check does that could not be completed.
func (f *shelvedFixture) openReview() {
	f.t.Helper()
	key := f.p.processingInputKey(f.source)
	state := processingCandidate{Item: f.source, AttemptID: uuid.NewString(), BriefYAML: recoveryBase, Extraction: &ExtractionResult{},
		GroundingFailure: &processingGroundingFailure{Kind: "omission_evidence_contract", Detail: "the evidence is not in the source"}}
	if err := f.p.saveCandidate(key, state, time.Time{}); err != nil {
		f.t.Fatal(err)
	}
	if err := f.p.completeCandidateSourceReview(key, state, storage.SourceReviewGrounding, storage.SourceReviewOpen); err != nil {
		f.t.Fatal(err)
	}
}

// The fact check could not be completed, and the item ended as a case for a
// person.
func TestUncheckedReportStartsAgain(t *testing.T) {
	f := newShelvedFixture(t)
	f.discarded()
	f.openReview()
	nvd := f.nvd()
	f.wantCheck("build-1", nvd, time.Now(), shelvedSourceID)
	// It has a brief now.
	if err := f.db.CreateDraft(&storage.Draft{ID: "new", Status: storage.StatusApproved, Source: "nvd", SourceIDs: `["` + shelvedSourceID + `"]`, BriefYAML: shelvedYAML, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.IndexContent(&storage.ContentIndexEntry{CVEID: "CVE-2026-4242", DraftID: "new", SourceID: shelvedSourceID, Source: "nvd", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	f.wantCheck("build-2", nvd, time.Now())
}

// A feed cannot be asked for one of its entries. In the seven days before 2
// January 2027, 52 reports of such sources were set aside, and no build started
// one of them again.
func TestReportOfAFeedStartsAgainFromTheCopyOfItsItem(t *testing.T) {
	writes := func(m *heldLeadModel) func(f *shelvedFixture, item scraper.RawItem) {
		return func(f *shelvedFixture, item scraper.RawItem) {
			f.p = New(Config{DB: f.db, LLMClient: m.client(), Publisher: f.pub, AutoPublish: true, QualityThreshold: 3, Logger: quietLogger()})
			f.round(item)
		}
	}
	for name, tc := range map[string]struct {
		end  func(f *shelvedFixture, item scraper.RawItem)
		want bool
	}{
		"its brief was set aside":          {writes(&heldLeadModel{}), true},
		"its check could not be completed": {func(f *shelvedFixture, item scraper.RawItem) { f.source = item; f.openReview() }, true},
		"its brief was published":          {writes(&heldLeadModel{grounded: true}), false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newShelvedFixture(t)
			f.discarded()
			item := heldLeadItem()
			item.PublishedAt = time.Now().Add(-48 * time.Hour)
			var want []string
			if tc.want {
				want = []string{item.SourceID}
			}
			nvd, now := f.nvd(), time.Now()
			delete(nvd.items, shelvedSourceID)
			for i, build := range []string{"build-1", "build-2"} {
				f.arrives(item)
				tc.end(f, item)
				if _, kept, err := f.db.KeptQuarantinedItem(item.SourceID); err != nil || kept != tc.want {
					t.Fatalf("a copy is kept: %v (%v), want %v", kept, err, tc.want)
				}
				f.wantCheck(build, nvd, now.Add(time.Duration(i)*time.Hour), want...)
				f.wantCheck(build, nvd, now.Add(time.Duration(i)*time.Hour+6*time.Minute))
			}
		})
	}
}

// NVD says whether a record still stands. Its copy does not.
func TestWithdrawnRecordDoesNotStartAgainFromItsCopy(t *testing.T) {
	f := newShelvedFixture(t)
	f.discarded()
	f.arrives(f.source)
	f.openReview()
	nvd := f.nvd()
	delete(nvd.items, shelvedSourceID)
	f.wantCheck("build-1", nvd, time.Now())
}

// Nobody was told that reports were set aside. The bot says so once a day.
func TestReportsSetAsideAreCountedInTheLog(t *testing.T) {
	f := newShelvedFixture(t)
	f.wantCheck("build-1", f.nvd(), time.Now(), shelvedSourceID)
	for _, line := range logLines(t, f.log.String()) {
		if line["msg"] == "reports set aside in the last seven days" && line["held"] == 1.0 && line["given_up"] == 0.0 && line["unchecked"] == 0.0 {
			return
		}
	}
	t.Fatalf("no count in the log:\n%s", f.log.String())
}
