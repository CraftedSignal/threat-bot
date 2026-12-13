package storage

import (
	"testing"
	"time"
)

func TestArtifactRetentionKeepsAssociatedBatchInputsAndResults(t *testing.T) {
	for _, capReached := range []bool{false, true} {
		t.Run(map[bool]string{false: "age", true: "capacity"}[capReached], func(t *testing.T) {
			db, err := Open(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			for _, key := range []string{"pending-input", "unaccepted-result", "completed"} {
				if err := db.PutLLMCache(key, `{"artifact":"exact request or unaccepted response"}`); err != nil {
					t.Fatal(err)
				}
			}
			if err := db.PutBatchJob([]string{"pending-input", "unaccepted-result"}, "creating:unknown-outcome"); err != nil {
				t.Fatal(err)
			}
			if err := db.PutLLMCache("accepted-parent", `{"version":1,"source_id":"pending-source","response":{"candidates":[]}}`); err != nil {
				t.Fatal(err)
			}
			if err := db.PutProcessingCheckpoint(ProcessingCheckpoint{SourceID: "pending-source", InputKey: "input", Payload: "candidate"}); err != nil {
				t.Fatal(err)
			}
			if err := db.PutLLMCache("invalid", "malformed expired artifact"); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			old := now.Add(-31 * 24 * time.Hour)
			if capReached {
				old = now.Add(-time.Hour)
			}
			if _, err := db.db.Exec("UPDATE llm_cache SET created_at=?", old); err != nil {
				t.Fatal(err)
			}
			if capReached {
				if _, err := db.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<50001)
INSERT INTO llm_cache(cache_key,response_json,created_at) SELECT 'completed-' || i,'{}',? FROM n`, now); err != nil {
					t.Fatal(err)
				}
			}
			if err := db.PruneProcessingArtifacts(now); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"pending-input", "unaccepted-result", "accepted-parent"} {
				if _, ok, err := db.GetLLMCache(key); err != nil || !ok {
					t.Fatalf("unresolved paid artifact pruned: key=%s ok=%v err=%v", key, ok, err)
				}
			}
			if _, ok, err := db.GetLLMCache("completed"); err != nil || ok {
				t.Fatalf("completed artifact failed to expire: ok=%v err=%v", ok, err)
			}
		})
	}
}

func TestArtifactRetentionKeepsAcceptedPrefixForUnresolvedCandidate(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.PutLLMCache("accepted-parent-report", `{"version":1,"source_id":"pending-source","response":{"candidates":[]}}`); err != nil {
		t.Fatal(err)
	}
	if err := db.PutProcessingCheckpoint(ProcessingCheckpoint{SourceID: "pending-source", InputKey: "input", Payload: "candidate suspended at child check"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := db.db.Exec("UPDATE llm_cache SET created_at=?", now.Add(-31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := db.PruneProcessingArtifacts(now); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.GetLLMCache("accepted-parent-report"); err != nil || !ok {
		t.Fatalf("accepted prefix removed while its child waits: ok=%v err=%v", ok, err)
	}
	if err := db.DeleteProcessingCheckpoint("pending-source"); err != nil {
		t.Fatal(err)
	}
	if err := db.PruneProcessingArtifacts(now); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.GetLLMCache("accepted-parent-report"); err != nil || ok {
		t.Fatalf("completed prefix did not expire: ok=%v err=%v", ok, err)
	}
}
