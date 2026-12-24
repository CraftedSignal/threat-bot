package storage

import (
	"testing"
	"time"
)

// A replay depended on the source returning the item again, and a feed lists
// an entry for a day or two: a fix that came later could not be applied to the
// item it was made for. A quarantine now keeps the item as it was queued.
//
// What can go wrong in the store, and is tested here:
//
//   - the copy is not the queued payload, or is kept under another ID;
//   - of two queued revisions the earlier one is kept;
//   - an item that was never queued gets a copy, or gets no quarantine record;
//   - a second quarantine of the item keeps the first copy because the record
//     is kept, or keeps the time the first copy was stored, so the new copy
//     expires early;
//   - an editorial hold keeps no copy;
//   - the record is written although the copy failed;
//   - an expired copy is returned before it is pruned;
//   - copies are never removed, or a copy is removed before its time;
//   - the retention is much shorter or longer than the seven days promised;
//   - a source review hold keeps no copy;
//   - the copy is still returned once a replay of the item was processed, so
//     a published item can be processed again, at once or after a reseed
//     cleared its seen state;
//   - the copy is not returned while a queued replay has not been processed,
//     so a replay that is dropped loses the item for good;
//   - a replay that is given up again loses the copy for good;
//   - a copy outlives the processing of another revision of its item;
//   - a copy is removed when its own revision is marked processed, as the
//     give-up path does, or when another item is.
func TestKeptQuarantinedItem(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	queue := func(id, revision, payload string) {
		t.Helper()
		if err := db.CommitIngestion("", time.Time{}, []IngestionCandidate{{SourceID: id, Source: "feed", Revision: revision, Payload: payload}}); err != nil {
			t.Fatal(err)
		}
	}
	quarantine := func(id string) {
		t.Helper()
		if err := db.QuarantinePipelineItem(id, "feed", "title", "brief", "held"); err != nil {
			t.Fatal(err)
		}
	}
	wantKept := func(id, want string) {
		t.Helper()
		got, ok, err := db.KeptQuarantinedItem(id)
		if err != nil {
			t.Fatal(err)
		}
		if got != want || ok != (want != "") {
			t.Errorf("copy of %s = %q ok=%v, want %q", id, got, ok, want)
		}
	}
	wantRecord := func(id string, want bool) {
		t.Helper()
		_, ok, err := db.PipelineQuarantineReason(id)
		if err != nil {
			t.Fatal(err)
		}
		if ok != want {
			t.Errorf("quarantine record of %s: %v, want %v", id, ok, want)
		}
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}

	age := func(id string, d time.Duration) {
		t.Helper()
		exec(`UPDATE quarantined_items SET stored_at = ? WHERE source_id = ?`, time.Now().UTC().Add(-d), id)
	}
	rows := func(id string) (n int) {
		t.Helper()
		if err := db.db.QueryRow(`SELECT COUNT(*) FROM quarantined_items WHERE source_id = ?`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// The revision queued last by time wins, not the one inserted last.
	queue("feed:a", "r1", `{"Content":"later"}`)
	queue("feed:a", "r2", `{"Content":"earlier"}`)
	exec(`UPDATE ingestion_candidates SET queued_at = ? WHERE revision = 'r2'`, time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano))
	queue("feed:b", "r1", `{"Content":"b"}`)
	wantKept("feed:a", "")
	quarantine("feed:a")
	quarantine("feed:b")
	wantKept("feed:a", `{"Content":"later"}`)
	wantKept("feed:b", `{"Content":"b"}`)

	quarantine("feed:unqueued")
	wantRecord("feed:unqueued", true)
	wantKept("feed:unqueued", "")

	// A later quarantine replaces the copy and restarts its retention.
	age("feed:a", quarantinedItemRetention-time.Hour)
	queue("feed:a", "r3", `{"Content":"newest"}`)
	quarantine("feed:a")
	wantKept("feed:a", `{"Content":"newest"}`)
	var restarted bool
	if err := db.db.QueryRow(`SELECT stored_at >= ? FROM quarantined_items WHERE source_id = 'feed:a'`, time.Now().UTC().Add(-time.Minute)).Scan(&restarted); err != nil || !restarted {
		t.Errorf("the copy of a later quarantine kept the time of the first: restarted=%v err=%v", restarted, err)
	}

	queue("feed:merge", "r1", `{"Content":"merge"}`)
	if _, err := db.EnsureMergeReviewHold(MergeReviewHold{SourceID: "feed:merge", Source: "feed", Title: "title", RawOutput: "brief", Reason: "held", InputKey: "input", AttemptID: "attempt"}); err != nil {
		t.Fatal(err)
	}
	wantKept("feed:merge", `{"Content":"merge"}`)

	queue("feed:source", "r1", `{"Content":"source"}`)
	if err := db.PutProcessingCheckpoint(ProcessingCheckpoint{SourceID: "feed:source", InputKey: "input", Payload: "checkpoint", RetryAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.EnsureSourceReviewHold(MergeReviewHold{SourceID: "feed:source", Source: "feed", Title: "title", RawOutput: "brief", Reason: "held", InputKey: "input", AttemptID: "attempt"}, "checkpoint"); err != nil {
		t.Fatal(err)
	}
	wantKept("feed:source", `{"Content":"source"}`)

	// The give-up path quarantines a revision and then marks it processed.
	seen := func(id, revision string) {
		t.Helper()
		if err := db.MarkSeenRevision(id, "feed", "title", revision); err != nil {
			t.Fatal(err)
		}
	}
	queue("feed:seen", "r1", `{"Content":"r1"}`)
	quarantine("feed:seen")
	seen("feed:seen", "r1")
	seen("feed:other", "r2")
	wantKept("feed:seen", `{"Content":"r1"}`)
	seen("feed:seen", "r2")
	wantKept("feed:seen", "")

	// A later quarantine of a newer revision keeps that revision's copy.
	queue("feed:moved", "r1", `{"Content":"r1"}`)
	quarantine("feed:moved")
	queue("feed:moved", "r2", `{"Content":"r2"}`)
	quarantine("feed:moved")
	seen("feed:moved", "r2")
	wantKept("feed:moved", `{"Content":"r2"}`)

	// A copy lasts as long as its item can still need it. A queued replay
	// leaves it, also when the service drops the replay unprocessed. A replay
	// that is given up again keeps it, also without a queued revision. A
	// replay that is processed ends it, and neither a reseed nor a later
	// quarantine brings it back.
	replay := func(id string) {
		t.Helper()
		if err := db.QueueReplay("feed", id, `{}`); err != nil {
			t.Fatal(err)
		}
		exec(`DELETE FROM ingestion_candidates WHERE source_id = ?`, id)
	}
	queue("feed:replayed", "r1", `{"Content":"replayed"}`)
	quarantine("feed:replayed")
	seen("feed:replayed", "r1") // the give-up path
	replay("feed:replayed")
	wantKept("feed:replayed", `{"Content":"replayed"}`)
	quarantine("feed:replayed") // given up again
	seen("feed:replayed", "r1")
	wantKept("feed:replayed", `{"Content":"replayed"}`)
	replay("feed:replayed")
	seen("feed:replayed", "r1") // processed this time
	wantKept("feed:replayed", "")
	if _, err := db.ReseedSource("feed", time.Time{}, "feed:replayed"); err != nil {
		t.Fatal(err)
	}
	wantKept("feed:replayed", "")
	quarantine("feed:replayed")
	wantKept("feed:replayed", "")

	const day = 24 * time.Hour
	queue("feed:young", "r1", `{"Content":"young"}`)
	queue("feed:aged", "r1", `{"Content":"aged"}`)
	quarantine("feed:young")
	quarantine("feed:aged")
	age("feed:young", 6*day)
	age("feed:aged", 8*day)
	wantKept("feed:young", `{"Content":"young"}`)
	wantKept("feed:aged", "")

	exec(`CREATE TRIGGER refuse_copy BEFORE INSERT ON quarantined_items BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	queue("feed:refused", "r1", `{}`)
	if err := db.QuarantinePipelineItem("feed:refused", "feed", "title", "brief", "held"); err == nil {
		t.Error("a failed copy was not reported")
	}
	wantRecord("feed:refused", false)
	exec(`DROP TRIGGER refuse_copy`)

	age("feed:a", quarantinedItemRetention+time.Hour)
	age("feed:b", quarantinedItemRetention-time.Hour)
	wantKept("feed:a", "")
	wantKept("feed:b", `{"Content":"b"}`)
	if rows("feed:a") != 1 {
		t.Fatal("the expired copy was removed before a quarantine")
	}
	quarantine("feed:unqueued")
	if rows("feed:a") != 0 || rows("feed:b") != 1 {
		t.Errorf("after the next quarantine: a=%d b=%d rows, want only a removed", rows("feed:a"), rows("feed:b"))
	}
}
