package storage

import (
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
		ok, err := db.HuntLeadRetriedBy(draft, build)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	record := func(draft, build string, at time.Time) {
		t.Helper()
		if err := db.RecordHuntLeadRetry(draft, build, at, at.Add(-window)); err != nil {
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
