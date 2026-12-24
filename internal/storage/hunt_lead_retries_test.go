package storage

import (
	"path/filepath"
	"testing"
	"time"
)

// A held draft gets its missing hunt lead stored by a pass that read the
// draft some model calls earlier. Ways the storage half can go wrong, each
// checked here:
//   - the lead is written over a draft that changed, was decided or was
//     released while the model was asked (a merge, an operator, the release);
//   - the lead is stored and a publication is queued with it, around the
//     release of cleared holds;
//   - a correlation summary computed for the old brief is kept for the new;
//   - a build is reported to have asked when another build did, or the
//     record of an earlier build survives next to a later one;
//   - records of drafts nothing asks about any more are kept for good.
func TestHeldDraftIsRevisedOnlyAsItWasRead(t *testing.T) {
	db, err := Open(t.TempDir() + "/drafts.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	held := `["` + EditorialHoldNotePrefix + `widget finding"]`
	for _, id := range []string{"held", "merged", "renoted", "approved", "released"} {
		if err := db.CreateDraft(&Draft{ID: id, Status: StatusPending, Source: "fixture", BriefYAML: "id: " + id + "\n", ValidationNotes: held, CreatedAt: now.Add(-time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	read := func(id string) *Draft {
		t.Helper()
		draft, err := db.GetDraft(id)
		if err != nil || draft == nil {
			t.Fatalf("draft %s: %v", id, err)
		}
		return draft
	}
	asRead := map[string]*Draft{}
	for _, id := range []string{"held", "merged", "renoted", "approved", "released"} {
		asRead[id] = read(id)
	}
	// What happens to four of them while the model is asked.
	if err := db.UpdateDraftYAML("merged", "id: merged\nsummary: a later source\n"); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendDraftReference("renoted", "Also reported by https://second.example/advisory"); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateDraftStatus("approved", StatusApproved, ""); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.ReleaseHeldDraft(asRead["released"], `["`+EditorialHoldClearedPrefix+`widget finding"]`); err != nil || !ok {
		t.Fatalf("releasing the fixture: %v %v", ok, err)
	}
	if err := db.SaveDraftCorrelation("held", "id: held\n", "summary of the old brief"); err != nil {
		t.Fatal(err)
	}
	intentsBefore, err := db.ListPublicationIntents()
	if err != nil {
		t.Fatal(err)
	}

	const revisedNotes = `["` + EditorialHoldNotePrefix + `widget finding","lead generated"]`
	for _, id := range []string{"merged", "renoted", "approved", "released"} {
		before := read(id)
		if ok, err := db.ReviseHeldDraft(asRead[id], "id: "+id+"\nlead: generated\n", revisedNotes); err != nil || ok {
			t.Fatalf("%s: revised=%v err=%v, want a draft that changed since it was read left alone", id, ok, err)
		}
		if after := read(id); after.BriefYAML != before.BriefYAML || after.ValidationNotes != before.ValidationNotes || after.Status != before.Status {
			t.Fatalf("%s: a refused revision wrote: %+v", id, after)
		}
	}
	if ok, err := db.ReviseHeldDraft(asRead["held"], "id: held\nlead: generated\n", revisedNotes); err != nil || !ok {
		t.Fatalf("held: revised=%v err=%v", ok, err)
	}
	after := read("held")
	if after.BriefYAML != "id: held\nlead: generated\n" || after.ValidationNotes != revisedNotes || after.Status != StatusPending || after.ReviewedAt != nil {
		t.Fatalf("revised draft: %+v", after)
	}
	var correlation *string
	if err := db.db.QueryRow(`SELECT correlation FROM drafts WHERE id = 'held'`).Scan(&correlation); err != nil || correlation != nil {
		t.Fatalf("the correlation summary of the old brief was kept: %v %v", correlation, err)
	}
	if intents, err := db.ListPublicationIntents(); err != nil || len(intents) != len(intentsBefore) {
		t.Fatalf("a revision queued a publication: %+v %v", intents, err)
	}
	if ok, err := db.ReviseHeldDraft(asRead["held"], "id: held\nlead: second\n", revisedNotes); err != nil || ok {
		t.Fatalf("a second revision from the same reading: %v %v", ok, err)
	}
}

func TestHuntLeadRetryIsRecordedPerBuild(t *testing.T) {
	db, err := Open(t.TempDir() + "/drafts.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	window := 7 * 24 * time.Hour
	retried := func(draft, build string) bool {
		t.Helper()
		retries, err := db.HuntLeadRetries(build)
		if err != nil {
			t.Fatal(err)
		}
		_, ok := retries[draft]
		return ok
	}
	record := func(draft, build string, at time.Time) {
		t.Helper()
		if err := db.RecordHuntLeadRetry(draft, build, true, at, at.Add(-window)); err != nil {
			t.Fatal(err)
		}
	}
	if retried("one", "build one") {
		t.Fatal("a draft nobody asked about is reported as retried")
	}
	record("one", "build one", now.Add(-8*24*time.Hour))
	if !retried("one", "build one") || retried("one", "build two") || retried("two", "build one") {
		t.Fatal("a retry is recorded for one draft and one build")
	}
	record("one", "build two", now.Add(-8*24*time.Hour))
	if retried("one", "build one") || !retried("one", "build two") {
		t.Fatal("a later build replaces the record of the earlier one")
	}
	// A week later nothing asks about that draft any more.
	record("two", "build two", now)
	var rows int
	if err := db.db.QueryRow(`SELECT COUNT(*) FROM hunt_lead_retries`).Scan(&rows); err != nil || rows != 1 || !retried("two", "build two") {
		t.Fatalf("records kept: %d (%v), want only the one inside the window", rows, err)
	}
	// A record written again counts from its last writing.
	record("two", "build two", now.Add(6*24*time.Hour))
	record("three", "build two", now.Add(8*24*time.Hour))
	if !retried("two", "build two") || !retried("three", "build two") {
		t.Fatal("a record inside the window was removed")
	}
}

// A build asks again for a draft whose request got no answer, after a pause
// and a bounded number of times. Ways its record can mislead it, each checked
// here:
//   - unanswered requests are not counted, so the build never stops asking;
//   - the count of an earlier build is carried into a later one, which then
//     has no tries of its own;
//   - the count goes on after a request was answered;
//   - the record keeps the time of the first request, so that a pause
//     measured from it is over at once.
func TestUnansweredHuntLeadRequestsAreCountedPerBuild(t *testing.T) {
	db, err := Open(t.TempDir() + "/drafts.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	hours := func(n int) time.Time { return now.Add(time.Duration(n) * time.Hour) }
	record := func(build string, answered bool, at time.Time) HuntLeadRetry {
		t.Helper()
		if err := db.RecordHuntLeadRetry("draft", build, answered, at, now.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		retries, err := db.HuntLeadRetries(build)
		if err != nil {
			t.Fatal(err)
		}
		retry, ok := retries["draft"]
		if !ok {
			t.Fatalf("%s has no record of its request", build)
		}
		return retry
	}
	for request, step := range []struct {
		build      string
		answered   bool
		unanswered int
	}{
		{"build one", false, 1},
		{"build one", false, 2},
		{"build one", false, 3},
		{"build two", false, 1}, // a later build has tries of its own
		{"build two", false, 2},
		{"build two", true, 0}, // an answer ends the count
		{"build two", false, 1},
	} {
		at := hours(2 * request)
		if got := record(step.build, step.answered, at); got.Unanswered != step.unanswered || !got.AskedAt.Equal(at) {
			t.Fatalf("request %d (%s, answered=%v): unanswered=%d at %v, want %d at %v", request, step.build, step.answered, got.Unanswered, got.AskedAt, step.unanswered, at)
		}
	}
}

// The first release of the retry record had no count of unanswered requests:
// it recorded a request only when it was answered. Ways the upgrade of such a
// database can go wrong, each checked here:
//   - the table is left as that release created it, so every read and write of
//     the record fails and no held draft is asked about again;
//   - a record of that release reads as a request without an answer, and the
//     build that was answered asks again;
//   - the upgrade fails at the second start, and with it the bot.
func TestHuntLeadRetriesOfTheFirstReleaseAreKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "drafts.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	asked := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for _, statement := range []string{
		`DROP TABLE hunt_lead_retries`,
		`CREATE TABLE hunt_lead_retries (draft_id TEXT PRIMARY KEY, build TEXT NOT NULL, asked_at DATETIME NOT NULL)`,
		`CREATE INDEX idx_hunt_lead_retries_asked_at ON hunt_lead_retries(asked_at)`,
	} {
		if _, err := db.db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if _, err := db.db.Exec(`INSERT INTO hunt_lead_retries (draft_id, build, asked_at) VALUES (?, ?, ?)`, "answered", "build one", asked); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	for start := 1; start <= 2; start++ {
		db, err = Open(path)
		if err != nil {
			t.Fatalf("start %d on the database of the first release: %v", start, err)
		}
		retries, err := db.HuntLeadRetries("build one")
		if err != nil {
			t.Fatalf("start %d: reading the records: %v", start, err)
		}
		if got, ok := retries["answered"]; !ok || got.Unanswered != 0 || !got.AskedAt.Equal(asked) {
			t.Fatalf("start %d: the record of the first release reads as %+v (found=%v), want an answered request at %v", start, got, ok, asked)
		}
		if start == 2 {
			break
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	defer db.Close()

	// The upgraded table counts like a new one.
	now := time.Now().UTC()
	for request := 1; request <= 2; request++ {
		if err := db.RecordHuntLeadRetry("unanswered", "build one", false, now, now.Add(-24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		retries, err := db.HuntLeadRetries("build one")
		if err != nil {
			t.Fatal(err)
		}
		if got := retries["unanswered"].Unanswered; got != request {
			t.Fatalf("unanswered request %d is counted as %d", request, got)
		}
		if got, ok := retries["answered"]; !ok || got.Unanswered != 0 {
			t.Fatalf("the record of the first release changed with another draft's request: %+v (found=%v)", got, ok)
		}
	}
}
