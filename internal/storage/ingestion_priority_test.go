package storage

// Before-code incident controls: urgency must not steal ordinary/fresh shares,
// reset one-shot retries, select future/stale/finished revisions, duplicate a
// delivery, exceed bytes, or lose fairness when its complete set is large.
import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestIngestionPrioritySharesAndRevalidatesNativeSQLite(t *testing.T) {
	db, err := Open(t.TempDir() + "/priority.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	old := now.Add(-24 * time.Hour).Format(time.RFC3339Nano)
	var priorities []IngestionIdentity
	for _, group := range []string{"hold", "priority", "due", "fresh"} {
		for i := 0; i < 160; i++ {
			id := fmt.Sprintf("%s:%03d", group, i)
			if err := db.CommitIngestion("fixture", time.Time{}, []IngestionCandidate{{SourceID: id, Source: "fixture", Revision: "r", Payload: "p"}}); err != nil {
				t.Fatal(err)
			}
			if group != "fresh" {
				retry := time.Time{}
				if group == "due" {
					retry = now.Add(-time.Hour)
				}
				if err := db.PutProcessingCheckpoint(ProcessingCheckpoint{SourceID: id, InputKey: "k", Payload: "retained", RetryAt: retry}); err != nil {
					t.Fatal(err)
				}
			}
			if group == "hold" || group == "due" {
				service := old
				if group == "due" {
					service = now.Add(-23 * time.Hour).Format(time.RFC3339Nano)
				}
				if _, err := db.db.Exec(`UPDATE ingestion_candidates SET queued_at=?,delivered_at=? WHERE source_id=?`, old, service, id); err != nil {
					t.Fatal(err)
				}
			}
			if group == "priority" {
				priorities = append(priorities, IngestionIdentity{id, "r"})
			}
		}
	}
	for i := 0; i < 1200; i++ {
		priorities = append(priorities, IngestionIdentity{fmt.Sprintf("absent:%04d", i), "r"})
	}
	// A priority may also be due; it consumes one shared-half slot, once.
	priorities = append(priorities, IngestionIdentity{"due:000", "r"})
	seenPriority := map[string]bool{}
	for turn := 0; turn < 4; turn++ {
		got, err := db.NextIngestionCandidatesWithPriority(200, priorities)
		if err != nil {
			t.Fatal(err)
		}
		counts := map[string]int{}
		seen := map[string]bool{}
		totalBytes := 0
		for _, c := range got {
			if seen[c.SourceID] {
				t.Fatalf("duplicate %s", c.SourceID)
			}
			seen[c.SourceID] = true
			totalBytes += len(c.Payload)
			group, _, _ := strings.Cut(c.SourceID, ":")
			counts[group]++
			if group == "priority" {
				seenPriority[c.SourceID] = true
			}
		}
		if turn == 0 && (counts["hold"] < 50 || counts["fresh"] < 50 || counts["priority"] < 49 || counts["due"] < 50) {
			t.Fatalf("saturated protected shares lost: %v", counts)
		}
		if len(got) > 200 || totalBytes > maxIngestionDeliveryBytes {
			t.Fatalf("admission bounds exceeded: %d %d", len(got), totalBytes)
		}
	}
	if len(seenPriority) != 160 {
		t.Fatalf("priority fairness lost: served %d of160", len(seenPriority))
	}

	for _, id := range []string{"future", "finished", "superseded"} {
		if err := db.CommitIngestion("fixture", time.Time{}, []IngestionCandidate{{SourceID: id, Source: "fixture", Revision: "old", Payload: "x"}}); err != nil {
			t.Fatal(err)
		}
		if err := db.PutProcessingCheckpoint(ProcessingCheckpoint{SourceID: id, RetryAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.MarkSeenRevision("finished", "fixture", "finished", "old"); err != nil {
		t.Fatal(err)
	}
	if err := db.CommitIngestion("fixture", time.Time{}, []IngestionCandidate{{SourceID: "superseded", Source: "fixture", Revision: "new", Payload: "n"}}); err != nil {
		t.Fatal(err)
	}
	got, err := db.NextIngestionCandidatesWithPriority(8, []IngestionIdentity{{"future", "old"}, {"finished", "old"}, {"superseded", "old"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range got {
		if c.SourceID == "future" || c.SourceID == "finished" || c.SourceID == "superseded" && c.Revision == "old" {
			t.Fatalf("ineligible priority delivered: %+v", c)
		}
	}
}

func TestIngestionPriorityUsesSharedByteBudget(t *testing.T) {
	db, err := Open(t.TempDir() + "/bytes.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	var priorities []IngestionIdentity
	for i, spec := range []struct {
		id    string
		bytes int
		retry time.Time
	}{
		{"hold", 1, time.Time{}}, {"due", 1 << 20, now.Add(-time.Hour)},
		{"priority-a", 2 << 20, time.Time{}}, {"priority-b", 2 << 20, time.Time{}},
		{"fresh", 1 << 20, time.Time{}},
	} {
		if err := db.CommitIngestion("fixture", time.Time{}, []IngestionCandidate{{SourceID: spec.id, Source: "fixture", Revision: "r", Payload: strings.Repeat("p", spec.bytes)}}); err != nil {
			t.Fatal(err)
		}
		if spec.id != "fresh" {
			if err := db.PutProcessingCheckpoint(ProcessingCheckpoint{SourceID: spec.id, Payload: "retained", RetryAt: spec.retry}); err != nil {
				t.Fatal(err)
			}
		}
		stamp := now.Add(-time.Duration(24-i) * time.Hour).Format(time.RFC3339Nano)
		if _, err := db.db.Exec(`UPDATE ingestion_candidates SET queued_at=?,delivered_at=? WHERE source_id=?`, stamp, stamp, spec.id); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(spec.id, "priority") {
			priorities = append(priorities, IngestionIdentity{spec.id, "r"})
		}
	}
	got, err := db.NextIngestionCandidatesWithPriority(8, priorities)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	total := 0
	for _, c := range got {
		if seen[c.SourceID] {
			t.Fatalf("duplicate %s", c.SourceID)
		}
		seen[c.SourceID] = true
		total += len(c.Payload)
	}
	if !seen["priority-a"] || !seen["hold"] || !seen["fresh"] || total > maxIngestionDeliveryBytes {
		t.Fatalf("shared priority bytes/progress: ids=%v bytes=%d", seen, total)
	}
	got, err = db.NextIngestionCandidatesWithPriority(8, priorities)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 || got[0].SourceID != "priority-b" {
		t.Fatalf("large priority not rotated fairly: %v", got)
	}
}
