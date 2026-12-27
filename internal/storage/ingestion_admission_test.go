package storage

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// First admission must not wait behind a complete rotation of editorial holds.
// Independent failure cases:
//   - 4,000 unchanged checkpointed holds consume the whole delivery;
//   - prioritizing first admission removes due retries or held-work progress;
//   - an interrupted first delivery loses admission priority before any checkpoint;
//   - a candidate appears twice, delivery limits grow, or untouched clocks move;
//   - a priority payload exceeds its soft share and exceeds the total byte budget.
//
// These fixtures exercise the production selector against real scratch SQLite.
func TestIngestionFirstAdmissionDoesNotWaitForHeldRotation(t *testing.T) {
	for _, freshBytes := range []int{1, 2 << 20} {
		t.Run(fmt.Sprintf("payload-%d", freshBytes), func(t *testing.T) {
			db, err := Open(t.TempDir() + "/queue.db")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			now := time.Now().UTC()
			old := now.Add(-24 * time.Hour).Format(time.RFC3339Nano)
			tx, err := db.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			for i := 0; i < 4000; i++ {
				id := fmt.Sprintf("held-%04d", i)
				if _, err = tx.Exec(`INSERT INTO ingestion_candidates(source_id,revision,source,payload,payload_bytes,queued_at,delivered_at) VALUES(?,?,?,?,?,?,?)`, id, "r", "feed", "p", 1, old, old); err != nil {
					t.Fatal(err)
				}
				if _, err = tx.Exec(`INSERT INTO processing_checkpoints(source_id,input_key,payload,retry_at) VALUES(?,?,?,?)`, id, "k", "reviewhold: true", time.Time{}.Format(time.RFC3339Nano)); err != nil {
					t.Fatal(err)
				}
			}
			if err = tx.Commit(); err != nil {
				t.Fatal(err)
			}
			fresh := IngestionCandidate{SourceID: "nvd:CVE-2026-160414", Source: "nvd", Revision: "new", Payload: strings.Repeat("n", freshBytes)}
			if err = db.CommitIngestion("nvd", now, []IngestionCandidate{fresh}); err != nil {
				t.Fatal(err)
			}
			before := time.Now().UTC()
			got, err := db.NextIngestionCandidates(200)
			if err != nil {
				t.Fatal(err)
			}
			found, bytes := false, 0
			ids := map[string]bool{}
			for _, candidate := range got {
				if ids[candidate.SourceID] {
					t.Fatalf("duplicate delivery: %s", candidate.SourceID)
				}
				ids[candidate.SourceID] = true
				bytes += len(candidate.Payload)
				found = found || candidate.SourceID == fresh.SourceID
			}
			if !found {
				t.Fatalf("first admission waited behind 4,000 unchanged holds: selected %d held candidates", len(got))
			}
			if len(got) > 200 || bytes > 4<<20 {
				t.Fatalf("delivery exceeds limits: count=%d bytes=%d", len(got), bytes)
			}
			if !ids["held-0000"] {
				t.Fatal("first admission prevented oldest held candidate from progressing")
			}
			var changed, remaining int
			if err = db.db.QueryRow(`SELECT COUNT(*) FROM ingestion_candidates WHERE delivered_at<>?`, old).Scan(&changed); err != nil {
				t.Fatal(err)
			}
			if changed != len(got) {
				t.Fatalf("delivery clocks moved for unselected candidates: changed=%d selected=%d", changed, len(got))
			}
			if err = db.db.QueryRow(`SELECT COUNT(*) FROM ingestion_candidates`).Scan(&remaining); err != nil || remaining != 4001 {
				t.Fatalf("delivery lost candidates: %d %v", remaining, err)
			}
			var stamp string
			if err = db.db.QueryRow(`SELECT delivered_at FROM ingestion_candidates WHERE source_id=?`, fresh.SourceID).Scan(&stamp); err != nil {
				t.Fatal(err)
			}
			delivered, err := time.Parse(time.RFC3339Nano, stamp)
			if err != nil || delivered.Before(before) || delivered.After(time.Now()) {
				t.Fatalf("first admission did not record its actual delivery: %q %v", stamp, err)
			}
		})
	}
}

func TestIngestionFirstAdmissionSharesWithDueRetriesAndHeldWork(t *testing.T) {
	db, err := Open(t.TempDir() + "/queue.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	stamp := func(at time.Time) string { return at.Format(time.RFC3339Nano) }
	for _, kind := range []string{"held", "due", "fresh"} {
		for i := 0; i < 200; i++ {
			id := fmt.Sprintf("%s-%03d", kind, i)
			queued, delivered := stamp(now.Add(-72*time.Hour)), stamp(now.Add(-48*time.Hour))
			if kind != "held" {
				queued, delivered = stamp(now.Add(-2*time.Hour)), stamp(now.Add(-2*time.Hour))
			}
			if _, err = db.db.Exec(`INSERT INTO ingestion_candidates(source_id,revision,source,payload,payload_bytes,queued_at,delivered_at) VALUES(?,?,?,?,?,?,?)`, id, "r", "feed", "p", 1, queued, delivered); err != nil {
				t.Fatal(err)
			}
			if kind != "fresh" {
				retry := time.Time{}
				if kind == "due" {
					retry = now.Add(-time.Hour)
				}
				if err = db.PutProcessingCheckpoint(ProcessingCheckpoint{SourceID: id, InputKey: "k", Payload: "reviewhold: true", RetryAt: retry}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	selected := map[string]bool{}
	for pass := 0; pass < 2; pass++ {
		got, err := db.NextIngestionCandidates(200)
		if err != nil {
			t.Fatal(err)
		}
		counts := map[string]int{}
		for _, c := range got {
			if selected[c.SourceID] {
				t.Fatalf("candidate repeated before waiting work received a turn: %s", c.SourceID)
			}
			selected[c.SourceID] = true
			counts[strings.Split(c.SourceID, "-")[0]]++
		}
		if len(got) != 200 || counts["due"] != 100 || counts["held"] < 50 || counts["fresh"] < 50 {
			t.Fatalf("pass %d did not preserve due retry share and admission/held progress: count=%d classes=%v", pass, len(got), counts)
		}
	}
	// An already delivered candidate without a checkpoint remains first-admission
	// work until real processing checkpoints or completes it, not just dispatch.
	if !selected["fresh-000"] || !selected["fresh-099"] {
		t.Fatal("uncheckpointed candidates lost first-admission service after earlier delivery")
	}
}
