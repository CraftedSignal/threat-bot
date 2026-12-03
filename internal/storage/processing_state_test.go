package storage

import (
	"path/filepath"
	"testing"
	"time"
)

func TestProcessingStateSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	cp := ProcessingCheckpoint{SourceID: "src", InputKey: "v1", Payload: "candidate", RetryAt: time.Now().Add(time.Hour)}
	if err := db.PutProcessingCheckpoint(cp); err != nil {
		t.Fatal(err)
	}
	if err := db.PutBatchJob([]string{"a", "b"}, "remote/job"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	got, err := db.GetProcessingCheckpoint("src")
	if err != nil || got == nil || got.Payload != "candidate" || got.InputKey != "v1" || !got.RetryAt.Equal(cp.RetryAt) {
		t.Fatalf("checkpoint: %+v %v", got, err)
	}
	if job, ok, err := db.GetBatchJob("b"); err != nil || !ok || job != "remote/job" {
		t.Fatalf("job: %q %v %v", job, ok, err)
	}
	if err := db.DeleteBatchJob([]string{"a"}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := db.GetBatchJob("b"); !ok {
		t.Fatal("unrelated batch key lost")
	}
}

func TestPublicationIntentIsAtomicWithDraftUpdate(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	d := &Draft{ID: "draft", Source: "test", Status: StatusApproved, BriefYAML: "old", CreatedAt: time.Now()}
	if err := db.CreateDraft(d); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordDraftUpdateWithPublication("missing", "bad", UpdateEvent{At: time.Now()}, "src", true); err == nil {
		t.Fatal("missing draft accepted")
	}
	intents, err := db.ListPublicationIntents()
	if err != nil || len(intents) != 0 {
		t.Fatalf("orphan intents: %v %v", intents, err)
	}
	if err := db.RecordDraftUpdateWithPublication("draft", "new", UpdateEvent{At: time.Now()}, "src", true); err != nil {
		t.Fatal(err)
	}
	intents, err = db.ListPublicationIntents()
	if err != nil || len(intents) != 1 || intents[0].BriefYAML != "new" {
		t.Fatalf("intent lost: %v %v", intents, err)
	}
	if err := db.DeletePublicationIntent("draft", "old"); err != nil {
		t.Fatal(err)
	}
	intents, _ = db.ListPublicationIntents()
	if len(intents) != 1 {
		t.Fatal("stale ack deleted newer intent")
	}
}

func TestChangedRevisionIsEligibleAndLegacyBaselineDoesNotReplay(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.MarkSeen("old", "test", "title"); err != nil {
		t.Fatal(err)
	}
	if seen, err := db.HasSeenRevision("old", "baseline"); err != nil || !seen {
		t.Fatalf("legacy replay: %v %v", seen, err)
	}
	if seen, err := db.HasSeenRevision("old", "changed"); err != nil || seen {
		t.Fatalf("changed source lost: %v %v", seen, err)
	}
	if err := db.MarkSeenRevision("old", "test", "title", "changed"); err != nil {
		t.Fatal(err)
	}
	if seen, _ := db.HasSeenRevision("old", "changed"); !seen {
		t.Fatal("completed revision not recorded")
	}
}
func TestConcurrentBatchClaimHasOneOwner(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "claim.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	results := make(chan bool, 2)
	errs := make(chan error, 2)
	for range 2 {
		go func() { ok, err := db.ClaimBatchJob([]string{"a", "b"}, "intent"); results <- ok; errs <- err }()
	}
	n := 0
	for range 2 {
		if <-results {
			n++
		}
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if n != 1 {
		t.Fatalf("paid work has %d owners", n)
	}
	if ok, err := db.ClaimBatchJob([]string{"c", "b"}, "another"); err != nil || ok {
		t.Fatalf("overlap claimed: %v %v", ok, err)
	}
	if _, ok, _ := db.GetBatchJob("c"); ok {
		t.Fatal("partial claim leaked")
	}
}

func TestBatchReconciliationCASNeverPartiallyOverwrites(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.PutBatchJob([]string{"a"}, "old")
	db.PutBatchJob([]string{"b"}, "newer")
	if ok, err := db.CompareAndSwapBatchJob([]string{"a", "b"}, "old", "replacement"); err != nil || ok {
		t.Fatalf("stale batch owner won: %v %v", ok, err)
	}
	if ref, _, _ := db.GetBatchJob("a"); ref != "old" {
		t.Fatal("partial reconciliation")
	}
	if ok, err := db.CompareAndSwapBatchJob([]string{"a"}, "old", ""); err != nil || !ok {
		t.Fatalf("unsent claim not released: %v %v", ok, err)
	}
	if _, ok, _ := db.GetBatchJob("a"); ok {
		t.Fatal("released claim remains")
	}
}
func TestProcessingSummarySeparatesRetriesFromChangedInputs(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	since := time.Now().Add(-time.Minute)
	for _, event := range []struct{ key, outcome string }{{"v1", "error"}, {"v1", "completed"}, {"v2", "completed"}} {
		if err := db.RecordProcessingEvent("source", event.key, "attempt", "process", event.outcome); err != nil {
			t.Fatal(err)
		}
	}
	s, err := db.ProcessingSummary(since)
	if err != nil {
		t.Fatal(err)
	}
	if s.ProcessPasses != 3 || s.DistinctInputs != 2 || s.RepeatedInputPasses != 1 || s.DistinctSources != 1 || s.ErrorPasses != 1 {
		t.Fatalf("misleading retry accounting: %+v", s)
	}
}
func TestArtifactRetentionPreservesUnresolvedWork(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now()
	db.PutLLMCache("old", "{}")
	db.PutLLMCache("new", "{}")
	if _, err := db.db.Exec("UPDATE llm_cache SET created_at=? WHERE cache_key='old'", now.Add(-31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	db.PutBatchJob([]string{"paid"}, "remote/job")
	db.PutProcessingCheckpoint(ProcessingCheckpoint{SourceID: "pending", InputKey: "key", Payload: "candidate"})
	if err := db.PruneProcessingArtifacts(now); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := db.GetLLMCache("old"); ok {
		t.Fatal("expired cache retained")
	}
	if _, ok, _ := db.GetLLMCache("new"); !ok {
		t.Fatal("fresh cache removed")
	}
	if _, ok, _ := db.GetBatchJob("paid"); !ok {
		t.Fatal("unresolved paid work deleted")
	}
	if cp, _ := db.GetProcessingCheckpoint("pending"); cp == nil {
		t.Fatal("candidate lost to retention")
	}
}

func TestUncachedBatchClaimIsAtomicAndRejectsExistingResults(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.PutLLMCache("already", `{"score":4}`); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.ClaimUncachedBatchJob([]string{"new", "already"}, "creating:one"); err != nil || ok {
		t.Fatalf("cached result claimed: %v %v", ok, err)
	}
	if _, found, err := db.GetBatchJob("new"); err != nil || found {
		t.Fatalf("partial reservation leaked: %v %v", found, err)
	}
	if ok, err := db.ClaimUncachedBatchJob([]string{"a", "b"}, "creating:one"); err != nil || !ok {
		t.Fatalf("new work not claimed: %v %v", ok, err)
	}
	if ok, err := db.ClaimUncachedBatchJob([]string{"c", "b"}, "creating:two"); err != nil || ok {
		t.Fatalf("overlapping work claimed: %v %v", ok, err)
	}
	if _, found, err := db.GetBatchJob("c"); err != nil || found {
		t.Fatalf("overlap leaked reservation: %v %v", found, err)
	}
}

func TestSourceBatchWorkSurvivesRestartAndFencesChangedInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source-work.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	original := SourceBatchWork{SourceID: "source", Stage: "assembly", InputKey: "input-1", RequestKey: "request-1", Payload: "original snapshot"}
	if got, acquired, err := db.ClaimSourceBatchWork(original); err != nil || !acquired || got != original {
		t.Fatalf("initial claim: %+v %v %v", got, acquired, err)
	}
	changed := original
	changed.InputKey, changed.RequestKey, changed.Payload = "input-2", "request-2", "new snapshot"
	if got, acquired, err := db.ClaimSourceBatchWork(changed); err != nil || acquired || got != original {
		t.Fatalf("changed input replaced paid work: %+v %v %v", got, acquired, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got, err := db.GetSourceBatchWork("source", "assembly"); err != nil || got == nil || *got != original {
		t.Fatalf("source work lost on restart: %+v %v", got, err)
	}
	if released, err := db.ResolveSourceBatchWork(changed); err != nil || released {
		t.Fatalf("stale caller released work: %v %v", released, err)
	}
	if released, err := db.ResolveSourceBatchWork(original); err != nil || released {
		t.Fatalf("unsettled work released: %v %v", released, err)
	}
	if err := db.PutLLMCache(original.RequestKey, `{"score":4}`); err != nil {
		t.Fatal(err)
	}
	if err := db.PutBatchJob([]string{original.RequestKey}, "remote/job"); err != nil {
		t.Fatal(err)
	}
	if released, err := db.ResolveSourceBatchWork(original); err != nil || released {
		t.Fatalf("active job released: %v %v", released, err)
	}
	if err := db.DeleteBatchJob([]string{original.RequestKey}); err != nil {
		t.Fatal(err)
	}
	if released, err := db.ResolveSourceBatchWork(original); err != nil || !released {
		t.Fatalf("settled work not released: %v %v", released, err)
	}
	if got, acquired, err := db.ClaimSourceBatchWork(changed); err != nil || !acquired || got != changed {
		t.Fatalf("changed source remained blocked: %+v %v %v", got, acquired, err)
	}
}

func TestConcurrentSourceBatchClaimsHaveOneOwner(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "source-claim.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	results := make(chan SourceBatchWork, 2)
	acquired := make(chan bool, 2)
	errs := make(chan error, 2)
	for _, key := range []string{"first", "second"} {
		go func(key string) {
			got, ok, err := db.ClaimSourceBatchWork(SourceBatchWork{SourceID: "source", Stage: "assembly", InputKey: key, RequestKey: key, Payload: key})
			results <- got
			acquired <- ok
			errs <- err
		}(key)
	}
	var got []SourceBatchWork
	owners := 0
	for range 2 {
		got = append(got, <-results)
		if <-acquired {
			owners++
		}
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if owners != 1 || got[0] != got[1] {
		t.Fatalf("source claims diverged: owners=%d values=%+v", owners, got)
	}
}
