package storage

import (
	"path/filepath"
	"testing"
	"time"
)

// An update that published a waiting draft left the draft waiting: its brief
// was public, and every step that reads the status took it for missing. Ways
// this can go wrong, each checked below:
//   - a step that publishes a waiting draft does not finish it (the defect);
//   - an update of an approved draft asks to approve it again;
//   - an update that publishes nothing queues a publication.
func TestEveryPublicationOfAWaitingDraftFinishesIt(t *testing.T) {
	steps := map[string]func(db *DB, publish bool) error{
		"merge": func(db *DB, publish bool) error {
			return db.RecordDraftUpdateWithPublication("draft", "updated", UpdateEvent{At: time.Now(), Level: "L1"}, "source:two", publish)
		},
		"text": func(db *DB, publish bool) error {
			return db.UpdateDraftYAMLWithPublication("draft", "updated", publish, false)
		},
	}
	for name, step := range steps {
		for _, status := range []string{StatusPending, StatusApproved} {
			t.Run(name+" "+status, func(t *testing.T) {
				db, err := Open(filepath.Join(t.TempDir(), "draft.db"))
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				if err := db.CreateDraft(&Draft{ID: "draft", Status: status, BriefYAML: "original", CreatedAt: time.Now()}); err != nil {
					t.Fatal(err)
				}
				if err := step(db, false); err != nil {
					t.Fatal(err)
				}
				if intents, err := db.ListPublicationIntents(); err != nil || len(intents) != 0 {
					t.Fatalf("an update that publishes nothing queued %+v %v", intents, err)
				}
				if err := step(db, true); err != nil {
					t.Fatal(err)
				}
				intents, err := db.ListPublicationIntents()
				if err != nil || len(intents) != 1 {
					t.Fatalf("queued %+v %v", intents, err)
				}
				if want := status == StatusPending; intents[0].CompleteDraft != want {
					t.Fatalf("publication finishes the %s draft: %v, want %v", status, intents[0].CompleteDraft, want)
				}
			})
		}
	}
}
