package storage

// The ways a give-up record and its replay can fail, written before the code:
//
//  1. a record that waits for a person turns into a give-up, or a later hold
//     leaves a give-up replayable
//  2. a later give-up does not take over the build, or changes the record's text
//  3. a database of the released schema cannot be opened, or its records read
//     as give-ups
//  4. a replay is queued without one of its conditions, over a kept copy that
//     changed since the caller read it, or over a saved checkpoint
//  5. a refused replay writes something; the mark is written without a queued
//     replay, or moves with a later one

import (
	"database/sql"
	"testing"
	"time"
)

const givenUpID = "src:item"

func openGivenUp(t *testing.T) (*DB, *sql.DB) {
	t.Helper()
	path := t.TempDir() + "/bot.db"
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	conn, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return db, conn
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestQuarantineKind(t *testing.T) { // modes 1, 2
	givenUp := func(build string) func(*DB) error {
		return func(db *DB) error {
			return db.QuarantineGivenUpItem(givenUpID, "src", "later", "later", "later", build)
		}
	}
	waiting := func(db *DB) error { return db.QuarantinePipelineItem(givenUpID, "src", "later", "later", "later") }
	mergeHold := func(db *DB) error {
		_, err := db.EnsureMergeReviewHold(MergeReviewHold{SourceID: givenUpID, Source: "src", Title: "hold", RawOutput: "hold", Reason: "hold", InputKey: "k", AttemptID: "a"})
		return err
	}
	for name, tc := range map[string]struct {
		first, then func(*DB) error
		build       string
		keepsText   bool
	}{
		"a later give-up takes over":        {givenUp("one"), givenUp("two"), "two", true},
		"a hold ends a give-up":             {givenUp("one"), waiting, "", true},
		"a review hold ends a give-up":      {givenUp("one"), mergeHold, "", false},
		"a hold stays a hold":               {waiting, givenUp("two"), "", true},
		"a review hold stays a hold":        {mergeHold, givenUp("two"), "", false},
		"a give-up without a build is none": {givenUp(""), givenUp("two"), "", true},
	} {
		t.Run(name, func(t *testing.T) {
			db, conn := openGivenUp(t)
			must(t, tc.first(db))
			read := func() (build, text string) {
				must(t, conn.QueryRow(`SELECT given_up_build, title||raw_output||error_message||created_at FROM pipeline_quarantine WHERE source_id=?`, givenUpID).Scan(&build, &text))
				return build, text
			}
			_, before := read()
			must(t, tc.then(db))
			build, after := read()
			if build != tc.build || (tc.keepsText && after != before) {
				t.Fatalf("build %q want %q, text %q then %q", build, tc.build, before, after)
			}
		})
	}
}

func TestGivenUpBuildMigration(t *testing.T) { // mode 3
	path := t.TempDir() + "/bot.db"
	old, err := sql.Open("sqlite", path)
	must(t, err)
	_, err = old.Exec(`CREATE TABLE pipeline_quarantine (source_id TEXT PRIMARY KEY, source TEXT NOT NULL, title TEXT, raw_output TEXT NOT NULL, error_message TEXT NOT NULL, created_at DATETIME NOT NULL);
INSERT INTO pipeline_quarantine VALUES ('src:item','src','t','r','reason','2026-01-01 00:00:00+00:00')`)
	must(t, err)
	must(t, old.Close())
	for range 2 {
		db, err := Open(path)
		must(t, err)
		var build, reason string
		must(t, db.db.QueryRow(`SELECT given_up_build, error_message FROM pipeline_quarantine WHERE source_id=?`, givenUpID).Scan(&build, &reason))
		must(t, db.Close())
		if build != "" || reason != "reason" {
			t.Fatalf("migrated record: build %q reason %q", build, reason)
		}
	}
}

func TestReplayGivenUpItem(t *testing.T) { // modes 4, 5
	const payload = `{"SourceID":"src:item","Source":"src","Revision":"r1"}`
	const markKey = "test-mark:" + givenUpID
	now := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	request := GivenUpReplay{SourceID: givenUpID, Source: "src", KeptJSON: payload, ItemJSON: payload, Build: "new", MarkKey: markKey, Now: now}
	seed := func(t *testing.T) (*DB, *sql.DB) {
		t.Helper()
		db, conn := openGivenUp(t)
		must(t, db.CommitIngestion("src", time.Time{}, []IngestionCandidate{{SourceID: givenUpID, Source: "src", Revision: "r1", Payload: payload}}))
		must(t, db.QuarantineGivenUpItem(givenUpID, "src", "title", "", "why", "old"))
		must(t, db.MarkSeenRevision(givenUpID, "src", "title", "r1"))
		return db, conn
	}
	state := func(t *testing.T, conn *sql.DB) (s [5]int) {
		t.Helper()
		for i, table := range []string{"pipeline_quarantine", "replay_items", "seen_items", "digest_state WHERE digest_type LIKE 'test-mark:%' AND 1", "quarantined_items"} {
			must(t, conn.QueryRow(`SELECT COUNT(*) FROM `+table).Scan(&s[i]))
		}
		return s
	}
	for name, tc := range map[string]struct {
		change func(t *testing.T, db *DB, conn *sql.DB)
		edit   func(r *GivenUpReplay)
	}{
		"no record": {change: func(t *testing.T, _ *DB, conn *sql.DB) {
			_, err := conn.Exec(`DELETE FROM pipeline_quarantine`)
			must(t, err)
		}},
		"a record that waits for a person": {change: func(t *testing.T, db *DB, _ *sql.DB) {
			must(t, db.QuarantinePipelineItem(givenUpID, "src", "title", "", "held"))
		}},
		"given up by the running build": {edit: func(r *GivenUpReplay) { r.Build = "old" }},
		"no running build":              {edit: func(r *GivenUpReplay) { r.Build = "" }},
		"an unfinished revision": {change: func(t *testing.T, db *DB, _ *sql.DB) {
			must(t, db.CommitIngestion("src", time.Time{}, []IngestionCandidate{{SourceID: givenUpID, Source: "src", Revision: "r2", Payload: payload}}))
		}},
		"no kept copy": {change: func(t *testing.T, _ *DB, conn *sql.DB) {
			_, err := conn.Exec(`DELETE FROM quarantined_items`)
			must(t, err)
		}},
		"an expired copy": {change: func(t *testing.T, _ *DB, conn *sql.DB) {
			_, err := conn.Exec(`UPDATE quarantined_items SET stored_at=?`, time.Now().UTC().Add(-quarantinedItemRetention-time.Hour))
			must(t, err)
		}},
		"a changed copy": {edit: func(r *GivenUpReplay) { r.KeptJSON = `{}` }},
		"a saved checkpoint": {change: func(t *testing.T, db *DB, _ *sql.DB) {
			must(t, db.PutProcessingCheckpoint(ProcessingCheckpoint{SourceID: givenUpID, InputKey: "k", Payload: "{}"}))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			db, conn := seed(t)
			if tc.change != nil {
				tc.change(t, db, conn)
			}
			r := request
			if tc.edit != nil {
				tc.edit(&r)
			}
			before := state(t, conn)
			reason, queued, err := db.ReplayGivenUpItem(r)
			if err != nil || queued || reason != "" || state(t, conn) != before {
				t.Fatalf("queued=%v reason=%q err=%v state %v then %v", queued, reason, err, before, state(t, conn))
			}
			if name == "a saved checkpoint" {
				if cp, err := db.GetProcessingCheckpoint(givenUpID); err != nil || cp == nil {
					t.Fatalf("checkpoint gone: %v %v", cp, err)
				}
			}
		})
	}

	db, conn := seed(t)
	replay := func(r GivenUpReplay) {
		t.Helper()
		reason, queued, err := db.ReplayGivenUpItem(r)
		if err != nil || !queued || reason != "why" {
			t.Fatalf("queued=%v reason=%q err=%v", queued, reason, err)
		}
		mark, err := db.GetDigestState(markKey)
		must(t, err)
		if mark == nil || !mark.LastPublished.Equal(now) || mark.Period != "replayed" {
			t.Fatalf("mark %+v", mark)
		}
		if got := state(t, conn); got != [5]int{0, 1, 0, 1, 1} {
			t.Fatalf("state %v", got)
		}
	}
	replay(request)
	must(t, db.QuarantineGivenUpItem(givenUpID, "src", "title", "", "why", "new"))
	must(t, db.MarkSeenRevision(givenUpID, "src", "title", "r1"))
	_, err := db.PendingReplays(time.Time{})
	must(t, err)
	later := request
	later.Build, later.Now = "newer", now.Add(time.Hour)
	replay(later)
}
