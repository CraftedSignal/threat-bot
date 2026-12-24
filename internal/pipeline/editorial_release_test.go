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
//     lost by the release.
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
		if got := intentIDs(); got != "cleared,corroborated" {
			t.Fatalf("cycle %d queued %q, want only the two cleared drafts", cycle, got)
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
	for _, id := range []string{"too-old", "still-held", "contract", "covered"} {
		if d, err := db.GetDraft(id); err != nil || d.ValidationNotes != held {
			t.Fatalf("%s changed: %+v %v", id, d, err)
		}
	}
	if err := p.recoverPublicationIntents(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(pub.queued, ",") != "cleared,corroborated" || intentIDs() != "" {
		t.Fatalf("published %v, intents left %q", pub.queued, intentIDs())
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

	off := New(Config{DB: db, Publisher: pub, AutoPublish: false, Logger: quietLogger()})
	add("publication-off", clean("publication-off"), held, time.Minute)
	if err := off.releaseClearedEditorialHolds(now); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(intentIDs(), "publication-off") {
		t.Fatal("a draft was released while publication is switched off")
	}
}
