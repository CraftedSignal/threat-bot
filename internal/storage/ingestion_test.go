package storage

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestIngestionTransactionRollsBackOnQueueWriteFailure(t *testing.T) {
	db, err := Open(t.TempDir() + "/queue.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.db.Exec(`CREATE TRIGGER fail_queue BEFORE INSERT ON ingestion_candidates WHEN NEW.source_id='two' BEGIN SELECT RAISE(ABORT,'queue unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	err = db.CommitIngestion("stream", at, []IngestionCandidate{{SourceID: "one", Revision: "r1", Payload: "one"}, {SourceID: "two", Revision: "r2", Payload: "two"}})
	if err == nil {
		t.Fatal("failed queue write succeeded")
	}
	var n int
	if err = db.db.QueryRow(`SELECT COUNT(*) FROM ingestion_candidates`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("partial queue commit: count=%d err=%v", n, err)
	}
	if state, err := db.GetScraperState("stream"); err != nil || state != nil {
		t.Fatalf("failed queue write advanced cursor: %+v %v", state, err)
	}
}

func TestIngestionBackpressureRetainsCursorAndCandidates(t *testing.T) {
	db, err := Open(t.TempDir() + "/queue.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Simulate a full unresolved payload budget without allocating 128 MiB.
	if _, err = db.db.Exec(`INSERT INTO ingestion_candidates(source_id,revision,source,payload,payload_bytes,queued_at) VALUES('held','r','stream','held',134217728,'2026-11-15T09:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	err = db.CommitIngestion("stream", time.Now(), []IngestionCandidate{{SourceID: "new", Revision: "r", Payload: "new"}})
	if !errors.Is(err, ErrIngestionBackpressure) {
		t.Fatalf("full queue did not apply backpressure: %v", err)
	}
	if state, err := db.GetScraperState("stream"); err != nil || state != nil {
		t.Fatalf("full queue advanced cursor: %+v %v", state, err)
	}
	var n int
	if err = db.db.QueryRow(`SELECT COUNT(*) FROM ingestion_candidates`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("full queue dropped held or retained partial new candidate: %d %v", n, err)
	}
}

func TestIngestionDeliveryRotatesHeldCandidatesAndPrioritizesFresh(t *testing.T) {
	db, err := Open(t.TempDir() + "/queue.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at := time.Now().UTC()
	var pending []IngestionCandidate
	for i := 0; i < 5; i++ {
		pending = append(pending, IngestionCandidate{SourceID: fmt.Sprintf("held-%d", i), Revision: "r", Payload: "held"})
	}
	if err := db.CommitIngestion("stream", at, pending); err != nil {
		t.Fatal(err)
	}
	delivered := map[string]bool{}
	first, err := db.NextIngestionCandidates(2)
	if err != nil || len(first) != 2 {
		t.Fatalf("first=%v %v", first, err)
	}
	for _, c := range first {
		delivered[c.SourceID] = true
	}
	if err := db.CommitIngestion("stream", at.Add(time.Second), []IngestionCandidate{{SourceID: "fresh", Revision: "r", Payload: "fresh"}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		batch, err := db.NextIngestionCandidates(2)
		if err != nil || len(batch) != 2 {
			t.Fatalf("batch=%v %v", batch, err)
		}
		for _, c := range batch {
			delivered[c.SourceID] = true
		}
	}
	if len(delivered) != 6 {
		t.Fatalf("held candidates starved new/backlog: %v", delivered)
	}
	// Idempotent overlap cannot replace payloads, create duplicates or regress.
	if err := db.CommitIngestion("stream", at.Add(-time.Hour), pending); err != nil {
		t.Fatal(err)
	}
	state, err := db.GetScraperState("stream")
	if err != nil || !state.LastPoll.Equal(at.Add(time.Second)) {
		t.Fatalf("watermark regressed: %+v %v", state, err)
	}
	var n int
	if err = db.db.QueryRow(`SELECT COUNT(*) FROM ingestion_candidates`).Scan(&n); err != nil || n != 6 {
		t.Fatalf("retry duplicated candidates: %d %v", n, err)
	}
	if err := db.MarkSeenRevision("held-0", "stream", "held", "r"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.NextIngestionCandidates(20); err != nil {
		t.Fatal(err)
	}
	if err = db.db.QueryRow(`SELECT COUNT(*) FROM ingestion_candidates WHERE source_id='held-0'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("completed candidate retained: %d %v", n, err)
	}
}

func TestIngestionDeliveryBoundsPayloadMemoryWithoutDroppingCandidates(t *testing.T) {
	db, err := Open(t.TempDir() + "/queue.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	payload := strings.Repeat("x", 3<<20)
	if err := db.CommitIngestion("stream", time.Now(), []IngestionCandidate{{SourceID: "one", Revision: "r", Payload: payload}, {SourceID: "two", Revision: "r", Payload: payload}}); err != nil {
		t.Fatal(err)
	}
	batch, err := db.NextIngestionCandidates(200)
	if err != nil || len(batch) != 1 {
		t.Fatalf("delivery accumulated oversized payload batch: count=%d err=%v", len(batch), err)
	}
	next, err := db.NextIngestionCandidates(200)
	if err != nil || len(next) != 1 || next[0].SourceID == batch[0].SourceID {
		t.Fatalf("bounded delivery starved remaining candidate: %+v %v", next, err)
	}
}

func TestIngestionDeliveryServicesHeldAndFreshUnderContinuousArrivals(t *testing.T) {
	for _, tc := range []struct {
		name                                     string
		limit, freshCount, heldBytes, freshBytes int
	}{
		{"count saturated", 200, 200, 4, 4},
		{"single candidate count", 1, 1, 4, 4},
		{"byte saturated", 200, 1, 4, 4 << 20},
		{"oversized held candidate", 200, 1, 5 << 20, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := Open(t.TempDir() + "/queue.db")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := db.CommitIngestion("stream", time.Now(), []IngestionCandidate{{SourceID: "held", Source: "stream", Revision: "r", Payload: strings.Repeat("h", tc.heldBytes)}}); err != nil {
				t.Fatal(err)
			}
			initial, err := db.NextIngestionCandidates(tc.limit)
			if err != nil || len(initial) != 1 {
				t.Fatalf("initial delivery count=%d err=%v", len(initial), err)
			}
			heldDeliveries, freshDeliveries := 0, 0
			for round := 0; round < 5; round++ {
				var fresh []IngestionCandidate
				for i := 0; i < tc.freshCount; i++ {
					fresh = append(fresh, IngestionCandidate{SourceID: fmt.Sprintf("fresh-%d-%d", round, i), Source: "stream", Revision: "r", Payload: strings.Repeat("f", tc.freshBytes)})
				}
				if err := db.CommitIngestion("stream", time.Now(), fresh); err != nil {
					t.Fatal(err)
				}
				batch, err := db.NextIngestionCandidates(tc.limit)
				if err != nil {
					t.Fatal(err)
				}
				totalBytes := 0
				for _, c := range batch {
					totalBytes += len(c.Payload)
					if c.SourceID == "held" {
						heldDeliveries++
						continue
					}
					freshDeliveries++
					if err := db.MarkSeenRevision(c.SourceID, c.Source, "fresh", "r"); err != nil {
						t.Fatal(err)
					}
				}
				if len(batch) > tc.limit || (totalBytes > 4<<20 && len(batch) != 1) {
					t.Fatalf("delivery exceeded count/byte bound: count=%d bytes=%d", len(batch), totalBytes)
				}
			}
			if heldDeliveries < 2 || freshDeliveries == 0 {
				t.Fatalf("continuous arrivals starved a class: held deliveries=%d fresh deliveries=%d", heldDeliveries, freshDeliveries)
			}
		})
	}
}

func TestIngestionMigrationCreatesDurableQueue(t *testing.T) {
	path := t.TempDir() + "/queue.db"
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`INSERT INTO ingestion_candidates(source_id,revision,source,payload,payload_bytes,queued_at) VALUES('pending','r','stream','payload',7,'2026-11-15T09:00:00Z')`); err != nil {
		_ = db.Close()
		t.Fatalf("migration did not create durable queue: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var payload string
	if err := db.db.QueryRow(`SELECT payload FROM ingestion_candidates WHERE source_id='pending' AND revision='r'`).Scan(&payload); err != nil || payload != "payload" {
		t.Fatalf("migration lost existing queued work: payload=%q err=%v", payload, err)
	}
	var index string
	if err := db.db.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name='ingestion_delivery_fair'`).Scan(&index); err != nil {
		t.Fatalf("fair retry index missing: %v", err)
	}
}

func TestIngestionMigrationPreservesExistingQueueAndWatermark(t *testing.T) {
	db, err := Open(t.TempDir() + "/queue.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	candidate := IngestionCandidate{SourceID: "retained", Source: "stream", Revision: "r1", Payload: "retained payload"}
	if err := db.CommitIngestion("stream", at, []IngestionCandidate{candidate}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`DROP INDEX ingestion_delivery_fair; CREATE INDEX ingestion_delivery ON ingestion_candidates(delivered_at,queued_at)`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := migrate(db.db); err != nil {
			t.Fatal(err)
		}
	}
	state, err := db.GetScraperState("stream")
	if err != nil || state == nil || !state.LastPoll.Equal(at) {
		t.Fatalf("migration changed durable watermark: %+v %v", state, err)
	}
	batch, err := db.NextIngestionCandidates(10)
	if err != nil || len(batch) != 1 || batch[0] != candidate {
		t.Fatalf("migration lost or changed queued work: %+v %v", batch, err)
	}
}

// A source has one current state: its most recently observed revision. Older
// queued observations must not be delivered after it, or rotating revisions
// rebuild the same candidate from stale evidence on every delivery.
func TestIngestionDeliverySupersedesOlderRevisionsOfASource(t *testing.T) {
	db, err := Open(t.TempDir() + "/queue.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at := time.Now().UTC()
	for i, batch := range [][]IngestionCandidate{
		{{SourceID: "nvd:CVE-2026-0001", Source: "nvd", Revision: "received", Payload: "received"}},
		{{SourceID: "nvd:CVE-2026-0001", Source: "nvd", Revision: "awaiting", Payload: "awaiting"}, {SourceID: "other", Source: "rss", Revision: "r", Payload: "other"}},
		// Two observations in one handoff: the later one is current.
		{{SourceID: "rss:item", Source: "rss", Revision: "first", Payload: "first"}, {SourceID: "rss:item", Source: "rss", Revision: "second", Payload: "second"}},
	} {
		if err := db.CommitIngestion("stream", at.Add(time.Duration(i)*time.Second), batch); err != nil {
			t.Fatal(err)
		}
	}
	// Batch retention queues a newer observation without a stream watermark.
	if err := db.CommitIngestion("", time.Time{}, []IngestionCandidate{{SourceID: "nvd:CVE-2026-0001", Source: "nvd", Revision: "analyzed", Payload: "analyzed"}}); err != nil {
		t.Fatal(err)
	}
	got, err := db.NextIngestionCandidates(10)
	if err != nil {
		t.Fatal(err)
	}
	delivered := map[string]string{}
	for _, c := range got {
		if prior, dup := delivered[c.SourceID]; dup {
			t.Fatalf("delivered two revisions of %s: %s and %s", c.SourceID, prior, c.Revision)
		}
		delivered[c.SourceID] = c.Revision
	}
	want := map[string]string{"nvd:CVE-2026-0001": "analyzed", "other": "r", "rss:item": "second"}
	if len(delivered) != len(want) {
		t.Fatalf("delivered %v, want %v", delivered, want)
	}
	for id, revision := range want {
		if delivered[id] != revision {
			t.Fatalf("delivered %v, want %v", delivered, want)
		}
	}
	var rows int
	if err := db.db.QueryRow(`SELECT COUNT(*) FROM ingestion_candidates WHERE source_id IN ('nvd:CVE-2026-0001','rss:item')`).Scan(&rows); err != nil || rows != 2 {
		t.Fatalf("superseded revisions still occupy the queue: rows=%d err=%v", rows, err)
	}
	// The current revision keeps rotating while it is held.
	again, err := db.NextIngestionCandidates(10)
	if err != nil || len(again) != 3 {
		t.Fatalf("current revisions not retained for retry: %v %v", again, err)
	}
	// Completing the current revision must not resurrect an older one that
	// was queued before it: that would reprocess stale evidence.
	if err := db.CommitIngestion("", time.Time{}, []IngestionCandidate{{SourceID: "late", Source: "rss", Revision: "old", Payload: "old"}}); err != nil {
		t.Fatal(err)
	}
	if err := db.CommitIngestion("", time.Time{}, []IngestionCandidate{{SourceID: "late", Source: "rss", Revision: "new", Payload: "new"}}); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkSeenRevision("late", "rss", "late", "new"); err != nil {
		t.Fatal(err)
	}
	final, err := db.NextIngestionCandidates(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range final {
		if c.SourceID == "late" {
			t.Fatalf("delivered %s revision %s after its newer revision completed", c.SourceID, c.Revision)
		}
	}
}

// A candidate whose retry time has passed must not wait for a whole rotation
// of the queue. Ways this can go wrong, each checked below:
//  1. a due retry is served after candidates that only wait (the defect: in
//     production the configured two-hour retry took a median of 26 hours);
//  2. a retry that is not due yet jumps the queue;
//  3. a due retry keeps its priority after it was served (a hot loop);
//  4. due retries take the whole batch and starve the rotation;
//  5. a hold saved with the zero retry time counts as due;
//  6. several due retries are not served oldest due first;
//  7. a candidate processed straight from its poll, never delivered by the
//     queue, gets no priority when its retry is due;
//  8. one batch delivers a candidate twice (a due retry that is also the
//     oldest of the rotation), or more than the limit;
//  9. a batch of one stops rotating.
func TestIngestionDeliveryServesDueRetriesBeforeTheRotation(t *testing.T) {
	db, err := Open(t.TempDir() + "/queue.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	stamp := func(at time.Time) string { return at.Format(time.RFC3339Nano) }
	queue := func(id string, queued time.Time, delivered string) {
		t.Helper()
		if _, err := db.db.Exec(`INSERT INTO ingestion_candidates(source_id,revision,source,payload,payload_bytes,queued_at,delivered_at) VALUES(?,?,?,?,?,?,?)`, id, "r", "stream", "p", 1, stamp(queued), delivered); err != nil {
			t.Fatal(err)
		}
	}
	checkpoint := func(id string, retry time.Time) {
		t.Helper()
		if err := db.PutProcessingCheckpoint(ProcessingCheckpoint{SourceID: id, InputKey: "k", Payload: "state", RetryAt: retry}); err != nil {
			t.Fatal(err)
		}
	}
	// Twenty holds, served between 40 and 21 hours ago: the rotation.
	for i := 0; i < 20; i++ {
		id := fmt.Sprintf("hold-%02d", i)
		queue(id, now.Add(-72*time.Hour), stamp(now.Add(-time.Duration(40-i)*time.Hour)))
		checkpoint(id, time.Time{})
	}
	// Served two hours ago, retry due one hour ago and half an hour ago.
	queue("due-later", now.Add(-50*time.Hour), stamp(now.Add(-2*time.Hour)))
	checkpoint("due-later", now.Add(-30*time.Minute))
	queue("due-first", now.Add(-50*time.Hour), stamp(now.Add(-2*time.Hour)))
	checkpoint("due-first", now.Add(-time.Hour))
	// Processed straight from its poll three hours ago, retry due since.
	queue("due-undelivered", now.Add(-3*time.Hour), "")
	checkpoint("due-undelivered", now.Add(-2*time.Hour))
	// The oldest of the rotation is also a due retry: one delivery, not two.
	queue("due-oldest", now.Add(-120*time.Hour), stamp(now.Add(-100*time.Hour)))
	checkpoint("due-oldest", now.Add(-3*time.Hour))
	// Served two hours ago, retry only due in an hour.
	queue("not-due", now.Add(-50*time.Hour), stamp(now.Add(-2*time.Hour)))
	checkpoint("not-due", now.Add(time.Hour))

	ids := func(batch []IngestionCandidate) []string {
		out := make([]string, len(batch))
		for i, c := range batch {
			out[i] = c.SourceID
		}
		return out
	}
	first, err := db.NextIngestionCandidates(8)
	if err != nil {
		t.Fatal(err)
	}
	got := ids(first)
	want := []string{"due-oldest", "due-undelivered", "due-first", "due-later", "hold-00", "hold-01", "hold-02", "hold-03"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("first batch\n got %v\nwant %v", got, want)
	}
	// Served once, a due retry is ordinary waiting work again, and the retry
	// that is not due never left the rotation.
	second, err := db.NextIngestionCandidates(8)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids(second) {
		if strings.HasPrefix(id, "due-") || id == "not-due" {
			t.Fatalf("second batch serves %q ahead of the rotation: %v", id, ids(second))
		}
	}
	if len(second) != 8 || second[0].SourceID != "hold-04" {
		t.Fatalf("rotation did not continue where it stopped: %v", ids(second))
	}

	// More due retries than half a batch: the rotation keeps its half.
	for i := 0; i < 10; i++ {
		id := fmt.Sprintf("flood-%02d", i)
		queue(id, now.Add(-50*time.Hour), stamp(now.Add(-2*time.Hour)))
		checkpoint(id, now.Add(-time.Duration(60-i)*time.Minute))
	}
	third, err := db.NextIngestionCandidates(8)
	if err != nil {
		t.Fatal(err)
	}
	got = ids(third)
	want = []string{"flood-00", "flood-01", "flood-02", "flood-03", "hold-12", "hold-13", "hold-14", "hold-15"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("flooded batch\n got %v\nwant %v", got, want)
	}
	// A batch of one has no room for a priority share and still rotates.
	one, err := db.NextIngestionCandidates(1)
	if err != nil || len(one) != 1 || one[0].SourceID != "hold-16" {
		t.Fatalf("batch of one: %v %v", ids(one), err)
	}
}

// The byte budget of a delivery is shared by the due retries and the
// rotation. Ways this can go wrong, each checked below:
//   - a candidate at the head of the rotation that is larger than the bytes
//     the due retries left is never delivered while due retries keep arriving,
//     and everything behind it waits with it;
//   - the due retries alone spend the whole budget and the rotation gets
//     nothing;
//   - the budget stops bounding a batch.
func TestIngestionDeliveryByteBudgetIsSharedWithoutBlocking(t *testing.T) {
	db, err := Open(t.TempDir() + "/queue.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	stamp := func(at time.Time) string { return at.Format(time.RFC3339Nano) }
	queue := func(id string, bytes int, delivered time.Time) {
		t.Helper()
		if _, err := db.db.Exec(`INSERT INTO ingestion_candidates(source_id,revision,source,payload,payload_bytes,queued_at,delivered_at) VALUES(?,?,?,?,?,?,?)`, id, "r", "stream", strings.Repeat("x", bytes), bytes, stamp(now.Add(-200*time.Hour)), stamp(delivered)); err != nil {
			t.Fatal(err)
		}
	}
	due := func(id string, bytes int, dueSince time.Duration) {
		t.Helper()
		queue(id, bytes, now.Add(-10*time.Hour))
		if err := db.PutProcessingCheckpoint(ProcessingCheckpoint{SourceID: id, InputKey: "k", Payload: "state", RetryAt: now.Add(-dueSince)}); err != nil {
			t.Fatal(err)
		}
	}
	batch := func() string {
		t.Helper()
		got, err := db.NextIngestionCandidates(8)
		if err != nil {
			t.Fatal(err)
		}
		ids := make([]string, len(got))
		for i, c := range got {
			ids[i] = c.SourceID
		}
		return strings.Join(ids, ",")
	}
	const mib = 1 << 20
	queue("head-oversized", maxIngestionDeliveryBytes+1, now.Add(-90*time.Hour))
	queue("behind-a", 1, now.Add(-80*time.Hour))
	queue("behind-b", 1, now.Add(-70*time.Hour))
	due("due-small", 1, time.Hour)
	// The oversized head is delivered beside the due retry; nothing else fits.
	if got := batch(); got != "due-small,head-oversized" {
		t.Fatalf("oversized rotation head: %s", got)
	}
	// Three due megabytes against the retries' half of the budget: two are
	// served, and the rotation fills what is left.
	due("due-mib-a", mib, 3*time.Hour)
	due("due-mib-b", mib, 2*time.Hour)
	due("due-mib-c", mib, time.Hour)
	queue("behind-mib", 2*mib, now.Add(-60*time.Hour))
	if got := batch(); got != "due-mib-a,due-mib-b,behind-a,behind-b" {
		t.Fatalf("due retries over their share of the bytes: %s", got)
	}
	if got := batch(); got != "due-mib-c,behind-mib,due-small" {
		t.Fatalf("remaining work: %s", got)
	}
}
