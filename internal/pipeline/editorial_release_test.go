package pipeline

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

type gatedPublisher struct {
	recoveryPublisher
	refuse string // a payload with this text fails the publication contract
	queued []string
}

func (p *gatedPublisher) ValidatePublication(s string) error {
	if p.refuse != "" && strings.Contains(s, p.refuse) {
		return errors.New("publication contract: refused widget")
	}
	return nil
}

func (p *gatedPublisher) PublishDraft(s, id, claim string) error {
	p.queued = append(p.queued, id)
	return p.recoveryPublisher.PublishDraft(s, id, claim)
}

// Nothing re-read a draft once it was held for editorial review, so a draft
// stayed held after the check that held it was corrected, and each one needed
// a manual approval. Ways the release can go wrong, each checked below:
//   - a held draft the checks no longer object to stays held (the defect);
//   - a draft the consistency checks still object to is published;
//   - a draft the publication contract refuses is published;
//   - a draft older than the window is published as if it were news;
//   - a draft that is pending for another reason is queued a second time;
//   - a released draft is queued again by the next cycle;
//   - the finding that held the draft disappears from its notes;
//   - one cycle releases more than its batch, or the rest is never released;
//   - drafts are released while publication is switched off;
//   - a CVE that an approved brief already covers gets a second brief;
//   - a corroboration note appended to the notes keeps the draft held, or is
//     lost by the release;
//   - two held drafts about one CVE are both published, in one cycle or in
//     the next, while the first still waits for its feed commit;
//   - a second brief is published for a CVE whose brief is public although
//     its draft is pending and held: a published brief whose update was
//     refused, or a held draft a later source merge made public.
func TestClearedEditorialHoldsAreReleasedOnce(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	pub := &gatedPublisher{refuse: "RefusedWidget"}
	p := New(Config{DB: db, Publisher: pub, AutoPublish: true, Logger: quietLogger()})
	now := time.Now().UTC()
	clean := func(id string) string {
		return strings.NewReplacer("brief-canonical-widget", "brief-"+id, "canonical-widget", id).Replace(recoveryBase) + recoveryNarrative
	}
	const finding = "CVE brief requires a substantive recommendation"
	objectionable := "id: brief-still\nslug: still\ntitle: 'WidgetServer flaw (CVE-2026-0001)'\nsummary: WidgetServer has a flaw.\nseverity: high\npublished_at: \"2026-12-01T00:00:00Z\"\ncves:\n  - id: CVE-2026-0001\ncontent: |\n  ## Overview\n  WidgetServer has a flaw.\n"
	if issues := ValidatePublicationConsistency(clean("fixture")); len(issues) != 0 {
		t.Fatalf("fixture meant to pass has findings: %v", issues)
	}
	if issues := ValidatePublicationConsistency(objectionable); len(issues) == 0 {
		t.Fatal("fixture meant to stay held has no finding")
	}
	held := fmt.Sprintf(`["normalized generated prose punctuation","%s%s"]`, storage.EditorialHoldNotePrefix, finding)
	add := func(id, briefYAML, notes string, age time.Duration) {
		t.Helper()
		if err := db.CreateDraft(&storage.Draft{ID: id, Status: storage.StatusPending, Source: "fixture", SourceIDs: `["fixture:` + id + `"]`, BriefYAML: briefYAML, ValidationNotes: notes, CreatedAt: now.Add(-age)}); err != nil {
			t.Fatal(err)
		}
	}
	add("cleared", clean("cleared"), held, time.Hour)
	add("too-old", clean("too-old"), held, 9*24*time.Hour)
	add("still-held", objectionable, held, time.Hour)
	add("contract", strings.Replace(clean("contract"), "WidgetServer security advisory", "RefusedWidget security advisory", 1), held, time.Hour)
	add("in-flight", clean("in-flight"), `["normalized generated prose punctuation"]`, time.Hour)
	const corroboration = "\nAlso reported by https://second.example/advisory"
	add("corroborated", clean("corroborated"), held+corroboration, 30*time.Minute)
	const coveredCVE = "CVE-2026-0002"
	withCVE := func(id string) string { return clean(id) + "cves:\n  - id: " + coveredCVE + "\n" }
	if issues := ValidatePublicationConsistency(withCVE("fixture")); len(issues) != 0 {
		t.Fatalf("CVE fixture meant to pass has findings: %v", issues)
	}
	add("covered", withCVE("covered"), held, time.Hour)
	if err := db.CreateDraft(&storage.Draft{ID: "published", Status: storage.StatusApproved, Source: "fixture", SourceIDs: `["fixture:published"]`, BriefYAML: withCVE("published"), CreatedAt: now.Add(-30 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"covered", "published"} {
		if err := db.IndexContent(&storage.ContentIndexEntry{CVEID: coveredCVE, DraftID: id, SourceID: "fixture:" + id, Source: "fixture"}); err != nil {
			t.Fatal(err)
		}
	}
	indexCVE := func(cve string, ids ...string) {
		t.Helper()
		for _, id := range ids {
			if err := db.IndexContent(&storage.ContentIndexEntry{CVEID: cve, DraftID: id, SourceID: "fixture:" + id, Source: "fixture"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	// A published brief whose update was refused is pending and held again.
	const refusedUpdateCVE = "CVE-2026-0004"
	wasPublished := clean("was-published") + "cves:\n  - id: " + refusedUpdateCVE + "\n"
	add("was-published", wasPublished, "", 6*time.Hour)
	if err := db.UpdateDraftStatus("was-published", storage.StatusApproved, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateDraftYAMLWithPublication("was-published", wasPublished, true, false); err != nil {
		t.Fatal(err)
	}
	if err := db.HoldPublicationIntent("was-published", wasPublished, finding); err != nil {
		t.Fatal(err)
	}
	add("second-of-published", clean("second-of-published")+"cves:\n  - id: "+refusedUpdateCVE+"\n", held, 5*time.Hour)
	indexCVE(refusedUpdateCVE, "was-published", "second-of-published")
	// A later source merge made the newer of two held drafts public.
	const mergedCVE = "CVE-2026-0005"
	mergedPublic := clean("merged-public") + "cves:\n  - id: " + mergedCVE + "\n"
	add("merged-public", mergedPublic, held, 90*time.Minute)
	if err := db.RecordDraftUpdateWithPublication("merged-public", mergedPublic, storage.UpdateEvent{At: now, Level: "L1", Summary: "added a reference"}, "fixture:later", false); err != nil {
		t.Fatal(err)
	}
	add("older-of-merged", clean("older-of-merged")+"cves:\n  - id: "+mergedCVE+"\n", held, 4*time.Hour)
	indexCVE(mergedCVE, "merged-public", "older-of-merged")
	const twinCVE = "CVE-2026-0003"
	for id, age := range map[string]time.Duration{"twin-older": 3 * time.Hour, "twin-newer": 2 * time.Hour} {
		add(id, clean(id)+"cves:\n  - id: "+twinCVE+"\n", held, age)
		if err := db.IndexContent(&storage.ContentIndexEntry{CVEID: twinCVE, DraftID: id, SourceID: "fixture:" + id, Source: "fixture"}); err != nil {
			t.Fatal(err)
		}
	}

	intentIDs := func() string {
		t.Helper()
		intents, err := db.ListPublicationIntents()
		if err != nil {
			t.Fatal(err)
		}
		ids := make([]string, len(intents))
		for i, intent := range intents {
			ids[i] = intent.DraftID
		}
		return strings.Join(ids, ",")
	}
	for cycle := 1; cycle <= 2; cycle++ {
		if err := p.releaseClearedEditorialHolds(now); err != nil {
			t.Fatal(err)
		}
		if got := intentIDs(); got != "twin-older,merged-public,cleared,corroborated" {
			t.Fatalf("cycle %d queued %q, want only the cleared drafts", cycle, got)
		}
	}
	draft, err := db.GetDraft("cleared")
	if err != nil {
		t.Fatal(err)
	}
	wantNotes := fmt.Sprintf(`["normalized generated prose punctuation","%s%s"]`, storage.EditorialHoldClearedPrefix, finding)
	if draft.Status != storage.StatusPending || draft.ValidationNotes != wantNotes {
		t.Fatalf("released draft status=%s notes=%s", draft.Status, draft.ValidationNotes)
	}
	if d, err := db.GetDraft("corroborated"); err != nil || d.ValidationNotes != wantNotes+corroboration {
		t.Fatalf("corroborated draft notes: %+v %v", d, err)
	}
	for _, id := range []string{"too-old", "still-held", "contract", "covered", "twin-newer", "second-of-published", "older-of-merged"} {
		if d, err := db.GetDraft(id); err != nil || d.ValidationNotes != held {
			t.Fatalf("%s changed: %+v %v", id, d, err)
		}
	}
	if err := p.recoverPublicationIntents(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(pub.queued, ",") != "twin-older,merged-public,cleared,corroborated" || intentIDs() != "" {
		t.Fatalf("published %v, intents left %q", pub.queued, intentIDs())
	}
	// The older twin is queued and waits for its feed commit: the newer one
	// stays held, also in a later cycle.
	if err := p.releaseClearedEditorialHolds(now); err != nil {
		t.Fatal(err)
	}
	if d, err := db.GetDraft("twin-newer"); err != nil || d.ValidationNotes != held || intentIDs() != "" {
		t.Fatalf("second brief for one CVE: %+v %v, intents %q", d, err, intentIDs())
	}

	// A corrected check can clear many holds at once: one cycle releases a
	// batch, oldest first, and the following cycles release the rest.
	for i := 0; i < editorialReleaseBatch+3; i++ {
		id := fmt.Sprintf("wave-%02d", i)
		add(id, clean(id), held, time.Duration(100-i)*time.Minute)
	}
	if err := p.releaseClearedEditorialHolds(now); err != nil {
		t.Fatal(err)
	}
	first := strings.Split(intentIDs(), ",")
	if len(first) != editorialReleaseBatch || first[0] != "wave-00" {
		t.Fatalf("first wave released %d drafts starting with %s", len(first), first[0])
	}
	if err := p.releaseClearedEditorialHolds(now); err != nil {
		t.Fatal(err)
	}
	if all := strings.Split(intentIDs(), ","); len(all) != editorialReleaseBatch+3 {
		t.Fatalf("second wave left %d of %d drafts queued", len(all), editorialReleaseBatch+3)
	}

	add("publication-off", clean("publication-off"), held, time.Minute)
	for name, off := range map[string]*Pipeline{
		"switched off": New(Config{DB: db, Publisher: pub, AutoPublish: false, Logger: quietLogger()}),
		"no publisher": New(Config{DB: db, AutoPublish: true, Logger: quietLogger()}),
	} {
		if err := off.releaseClearedEditorialHolds(now); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(intentIDs(), "publication-off") {
			t.Fatalf("a draft was released with publication %s", name)
		}
	}
}

// A draft whose first publication is queued can change before the queue
// accepts it, by an update that queues nothing itself. Ways this can go wrong,
// each checked below:
//   - the queued publication is discarded and nothing publishes the draft
//     again: it stays pending with no hold and no publication (the defect);
//   - the stale content is published instead of the current content;
//   - current content the gate refuses is published, or is left without a
//     hold an operator and the release can see;
//   - a superseded update of an approved brief is published a second time;
//   - the content that is published carries no subscriber notice.
func TestSupersededFirstPublicationFollowsTheDraft(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	pub := &gatedPublisher{refuse: "RefusedWidget"}
	p := New(Config{DB: db, Publisher: pub, AutoPublish: true, Logger: quietLogger()})
	db.ConfigureNoticeCapture("fixture-authority")
	first := func(id, queued, current string) {
		t.Helper()
		if err := db.CreateDraftWithPublication(&storage.Draft{ID: id, Status: storage.StatusPending, Source: "fixture", BriefYAML: queued, CreatedAt: time.Now()}, ""); err != nil {
			t.Fatal(err)
		}
		if err := db.UpdateDraftYAML(id, current); err != nil {
			t.Fatal(err)
		}
	}
	first("follows", "queued snapshot", "current snapshot")
	first("refused", "queued snapshot", "current RefusedWidget snapshot")
	if err := db.CreateDraft(&storage.Draft{ID: "approved", Status: storage.StatusApproved, Source: "fixture", BriefYAML: "published", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateDraftYAMLWithPublication("approved", "queued update", true, false); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateDraftYAML("approved", "later update"); err != nil {
		t.Fatal(err)
	}
	if err := p.recoverPublicationIntents(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(pub.queued, ",") != "follows" || pub.payload != "current snapshot" || pub.updates != 0 {
		t.Fatalf("published drafts %v payload %q updates %d", pub.queued, pub.payload, pub.updates)
	}
	if intents, err := db.ListPublicationIntents(); err != nil || len(intents) != 0 {
		t.Fatalf("intents left: %+v %v", intents, err)
	}
	if notices, err := db.NoticeIntentsForRevision("follows", "current snapshot"); err != nil || len(notices) != 1 {
		t.Fatalf("subscriber notice for the content that was published: %+v %v", notices, err)
	}
	refused, err := db.GetDraft("refused")
	if err != nil || refused.Status != storage.StatusPending || !strings.Contains(refused.ValidationNotes, `"`+storage.EditorialHoldNotePrefix) {
		t.Fatalf("refused content is not held: %+v %v", refused, err)
	}
}
