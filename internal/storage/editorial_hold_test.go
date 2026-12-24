package storage

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A draft held for editorial review is released when the checks no longer
// find anything in it. Ways the storage half can go wrong, each checked here:
//   - a draft outside the window, decided, back to pending after an approval,
//     or pending for another reason (in flight, imported) is listed as held;
//   - a draft an operator corrected is listed, so it would be published
//     without its separate approval;
//   - held drafts are not listed oldest first;
//   - a release writes when the draft changed, was decided or was released in
//     the meantime (a merge between the check and the write);
//   - a release changes the notes but queues no publication, or the reverse;
//   - a second release queues the draft again;
//   - the discovery claim of the draft is lost, or a claim a later source
//     brought is taken for it;
//   - the publication is queued without the record that notifies subscribers.
func TestHeldDraftsAreListedAndReleasedExactlyOnce(t *testing.T) {
	db, err := Open(t.TempDir() + "/drafts.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	held := `["` + EditorialHoldNotePrefix + `widget finding"]`
	add := func(id, status, notes string, age time.Duration) {
		t.Helper()
		if err := db.CreateDraft(&Draft{ID: id, Status: status, Source: "fixture", BriefYAML: "id: " + id + "\n", ValidationNotes: notes, CreatedAt: now.Add(-age)}); err != nil {
			t.Fatal(err)
		}
	}
	add("held-new", StatusPending, held, time.Hour)
	add("held-old", StatusPending, held, 48*time.Hour)
	add("held-outside", StatusPending, held, 9*24*time.Hour)
	add("held-corrected", StatusPending, held, 2*time.Hour)
	add("in-flight", StatusPending, `["normalized generated prose punctuation"]`, time.Hour)
	add("released-before", StatusPending, `["`+EditorialHoldClearedPrefix+`widget finding"]`, time.Hour)
	add("approved", StatusApproved, held, time.Hour)
	add("rejected", StatusRejected, held, time.Hour)
	add("held-after-approval", StatusPending, held, time.Hour)
	if _, err := db.db.Exec(`UPDATE drafts SET reviewed_at = ? WHERE id = 'held-after-approval'`, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`INSERT INTO draft_editorial_corrections(draft_id,draft_status,brief_id,operator,reason,previous_yaml,revised_yaml,previous_update_count,revised_update_count,backup_path,corrected_at) VALUES('held-corrected','pending','b','op','r','p','n',0,0,'/b',?)`, now); err != nil {
		t.Fatal(err)
	}
	var listed []*Draft
	for d, err := range db.HeldDraftsSince(now.Add(-7 * 24 * time.Hour)) {
		if err != nil {
			t.Fatal(err)
		}
		listed = append(listed, d)
	}
	var ids []string
	for _, d := range listed {
		ids = append(ids, d.ID)
	}
	if strings.Join(ids, ",") != "held-old,held-new" {
		t.Fatalf("held drafts listed: %v", ids)
	}

	// The draft's own index rows come first: an alias row without a claim,
	// then its claim. A source merged later brought another claim.
	for _, claim := range []string{"", "claim-widget", "claim-zz-merged-later"} {
		if _, err := db.db.Exec(`INSERT INTO content_index(cve_id,title_hash,claim_key,draft_id,source_id,source,created_at) VALUES('','h',?,'held-old','fixture:1','fixture',?)`, claim, now); err != nil {
			t.Fatal(err)
		}
	}
	db.ConfigureNoticeCapture("fixture-authority")
	cleared := `["` + EditorialHoldClearedPrefix + `widget finding"]`
	stale := *listed[0]
	stale.BriefYAML = "id: merged-since\n"
	renoted := *listed[0]
	renoted.ValidationNotes = `["` + EditorialHoldNotePrefix + `another finding"]`
	for name, draft := range map[string]*Draft{
		"changed payload":     &stale,
		"changed notes":       &renoted,
		"decided":             {ID: "approved", BriefYAML: "id: approved\n", ValidationNotes: held},
		"held after approval": {ID: "held-after-approval", BriefYAML: "id: held-after-approval\n", ValidationNotes: held},
	} {
		if ok, err := db.ReleaseHeldDraft(draft, cleared); err != nil || ok {
			t.Fatalf("%s: released=%v err=%v", name, ok, err)
		}
	}
	if intents, _ := db.ListPublicationIntents(); len(intents) != 0 {
		t.Fatalf("refused release queued a publication: %+v", intents)
	}
	if ok, err := db.ReleaseHeldDraft(listed[0], cleared); err != nil || !ok {
		t.Fatalf("release: %v %v", ok, err)
	}
	if ok, err := db.ReleaseHeldDraft(listed[0], cleared); err != nil || ok {
		t.Fatalf("second release of the same snapshot: %v %v", ok, err)
	}
	intents, err := db.ListPublicationIntents()
	if err != nil || len(intents) != 1 {
		t.Fatalf("intents: %+v %v", intents, err)
	}
	if got := fmt.Sprintf("%s|%s|%s|%t", intents[0].DraftID, intents[0].BriefYAML, intents[0].ClaimKey, intents[0].CompleteDraft); got != "held-old|id: held-old\n|claim-widget|true" {
		t.Fatalf("queued intent: %s", got)
	}
	if notices, err := db.NoticeIntentsForRevision("held-old", "id: held-old\n"); err != nil || len(notices) != 1 {
		t.Fatalf("subscriber notice for the release: %+v %v", notices, err)
	}
	after, err := db.GetDraft("held-old")
	if err != nil || after.Status != StatusPending || after.ValidationNotes != cleared {
		t.Fatalf("released draft: %+v %v", after, err)
	}
	ids = nil
	for d, err := range db.HeldDraftsSince(now.Add(-7 * 24 * time.Hour)) {
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, d.ID)
	}
	if strings.Join(ids, ",") != "held-new" {
		t.Fatalf("held drafts after the release: %v", ids)
	}
}
