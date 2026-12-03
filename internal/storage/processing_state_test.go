package storage

import (
	"fmt"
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

func TestSourceBatchIdentitiesFenceOtherSourcesUntilSettlement(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	first := SourceBatchWork{SourceID: "first", Stage: "assembly", InputKey: "one", RequestKey: "key-one", Payload: "one"}
	second := SourceBatchWork{SourceID: "second", Stage: "assembly", InputKey: "two", RequestKey: "key-two", Payload: "two"}
	if _, ok, err := db.ClaimSourceBatchWorkWithIdentities(first, []string{"cve:CVE-2099-1001", "source:first"}); err != nil || !ok {
		t.Fatalf("first claim failed: %v %v", ok, err)
	}
	if _, ok, err := db.ClaimSourceBatchWorkWithIdentities(second, []string{"source:second", "cve:CVE-2099-1001"}); err != nil || ok {
		t.Fatalf("overlapping source claimed: %v %v", ok, err)
	}
	if work, err := db.GetSourceBatchWork("second", "assembly"); err != nil || work != nil {
		t.Fatalf("conflicting claim partially saved: %+v %v", work, err)
	}
	if err := db.PutLLMCache(first.RequestKey, `{"score":4}`); err != nil {
		t.Fatal(err)
	}
	if released, err := db.ResolveSourceBatchWork(first); err != nil || !released {
		t.Fatalf("settled source not released: %v %v", released, err)
	}
	if _, ok, err := db.ClaimSourceBatchWorkWithIdentities(second, []string{"source:second", "cve:CVE-2099-1001"}); err != nil || !ok {
		t.Fatalf("settled identity remained blocked: %v %v", ok, err)
	}
}

func TestPruneKeepsCachedAnswersOwnedByUnfinishedSources(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	work := SourceBatchWork{SourceID: "source", Stage: "assembly", InputKey: "input", RequestKey: "paid", Payload: "snapshot"}
	if _, ok, err := db.ClaimSourceBatchWork(work); err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	if err := db.PutLLMCache(work.RequestKey, `{"score":4}`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec("UPDATE llm_cache SET created_at=? WHERE cache_key=?", time.Now().Add(-40*24*time.Hour), work.RequestKey); err != nil {
		t.Fatal(err)
	}
	if err := db.PruneProcessingArtifacts(time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, found, err := db.GetLLMCache(work.RequestKey); err != nil || !found {
		t.Fatalf("owned paid result was pruned: %v %v", found, err)
	}
}

func TestCompletedSourceBatchFenceRecoversAfterCrash(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	work := SourceBatchWork{SourceID: "source", Stage: "assembly", Revision: "new", InputKey: "input", RequestKey: "paid", Payload: "snapshot"}
	if _, ok, err := db.ClaimSourceBatchWorkWithIdentities(work, []string{"incident"}); err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	if err := db.PutLLMCache(work.RequestKey, `{"score":4}`); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkSeenRevision(work.SourceID, "vendor", "title", "old"); err != nil {
		t.Fatal(err)
	}
	if err := db.ResolveSeenSourceBatchWork(); err != nil {
		t.Fatal(err)
	}
	if got, err := db.GetSourceBatchWork(work.SourceID, work.Stage); err != nil || got == nil {
		t.Fatalf("old revision released new work: %+v %v", got, err)
	}
	if err := db.MarkSeenRevision(work.SourceID, "vendor", "title", work.Revision); err != nil {
		t.Fatal(err)
	}
	if err := db.PutBatchJob([]string{work.RequestKey}, "remote/job"); err != nil {
		t.Fatal(err)
	}
	if err := db.ResolveSeenSourceBatchWork(); err != nil {
		t.Fatal(err)
	}
	if got, err := db.GetSourceBatchWork(work.SourceID, work.Stage); err != nil || got == nil {
		t.Fatalf("active job released: %+v %v", got, err)
	}
	if err := db.DeleteBatchJob([]string{work.RequestKey}); err != nil {
		t.Fatal(err)
	}
	if err := db.ResolveSeenSourceBatchWork(); err != nil {
		t.Fatal(err)
	}
	if got, err := db.GetSourceBatchWork(work.SourceID, work.Stage); err != nil || got != nil {
		t.Fatalf("completed work not reconciled: %+v %v", got, err)
	}
	other := SourceBatchWork{SourceID: "other", Stage: "assembly", Revision: "other", InputKey: "other", RequestKey: "other", Payload: "other"}
	if _, ok, err := db.ClaimSourceBatchWorkWithIdentities(other, []string{"incident"}); err != nil || !ok {
		t.Fatalf("identity not released: %v %v", ok, err)
	}
}

func TestGroundingAttemptReservationIsIdempotentAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grounding-attempt.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if n, ok, err := db.ReserveGroundingAttemptOnce("source", "attempt-a", 2); err != nil || !ok || n != 1 {
		t.Fatalf("first reservation: %d %v %v", n, ok, err)
	}
	if n, ok, err := db.ReserveGroundingAttemptOnce("source", "attempt-a", 2); err != nil || !ok || n != 1 {
		t.Fatalf("duplicate charged: %d %v %v", n, ok, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if n, ok, err := db.ReserveGroundingAttemptOnce("source", "attempt-a", 2); err != nil || !ok || n != 1 {
		t.Fatalf("restart charged again: %d %v %v", n, ok, err)
	}
	if n, ok, err := db.ReserveGroundingAttemptOnce("source", "attempt-b", 2); err != nil || !ok || n != 2 {
		t.Fatalf("second reservation: %d %v %v", n, ok, err)
	}
	if n, ok, err := db.ReserveGroundingAttemptOnce("source", "attempt-c", 2); err != nil || ok || n != 2 {
		t.Fatalf("budget exceeded: %d %v %v", n, ok, err)
	}
}

func TestConcurrentGroundingAttemptTokenCountsOnce(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "attempt-race.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	type result struct {
		n   int
		ok  bool
		err error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			n, ok, err := db.ReserveGroundingAttemptOnce("source", "same-token", 2)
			results <- result{n, ok, err}
		}()
	}
	for range 2 {
		r := <-results
		if r.err != nil || !r.ok || r.n != 1 {
			t.Fatalf("same token reserved more than once: %+v", r)
		}
	}
	if n, ok, err := db.ReserveGroundingAttemptOnce("source", "next-token", 2); err != nil || !ok || n != 2 {
		t.Fatalf("next token wrong: %d %v %v", n, ok, err)
	}
}

func TestGroundingAttemptCompletionAtomicallyUpdatesCheckpointAndBudget(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cp := ProcessingCheckpoint{SourceID: "source", InputKey: "input", Payload: "attempt-in-progress", RetryAt: time.Now().UTC()}
	if err := db.PutProcessingCheckpoint(cp); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.ReserveGroundingAttemptOnce("source", "token", 2); err != nil || !ok {
		t.Fatalf("reserve: %v %v", ok, err)
	}
	next := cp
	next.Payload = "verdict-saved"
	stale := cp
	stale.Payload = "stale"
	if changed, err := db.CompleteGroundingAttempt("token", stale, next, true); err != nil || changed {
		t.Fatalf("stale completion changed state: %v %v", changed, err)
	}
	if n, ok, err := db.ReserveGroundingAttemptOnce("source", "token", 2); err != nil || !ok || n != 1 {
		t.Fatalf("stale completion changed budget: %d %v %v", n, ok, err)
	}
	if changed, err := db.CompleteGroundingAttempt("token", cp, next, true); err != nil || !changed {
		t.Fatalf("completion: %v %v", changed, err)
	}
	got, err := db.GetProcessingCheckpoint("source")
	if err != nil || got == nil || got.Payload != next.Payload {
		t.Fatalf("verdict not durable: %+v %v", got, err)
	}
	if n, ok, err := db.ReserveGroundingAttemptOnce("source", "new-token", 2); err != nil || !ok || n != 1 {
		t.Fatalf("successful completion did not clear budget: %d %v %v", n, ok, err)
	}
}

func TestOldGroundingAttemptCannotCompleteNewerCheckpoint(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cp := ProcessingCheckpoint{SourceID: "source", InputKey: "input", Payload: "newer-attempt", RetryAt: time.Now().UTC()}
	if err := db.PutProcessingCheckpoint(cp); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.ReserveGroundingAttemptOnce("source", "old", 3); err != nil || !ok {
		t.Fatalf("old reserve: %v %v", ok, err)
	}
	if _, ok, err := db.ReserveGroundingAttemptOnce("source", "new", 3); err != nil || !ok {
		t.Fatalf("new reserve: %v %v", ok, err)
	}
	next := cp
	next.Payload = "verdict"
	if changed, err := db.CompleteGroundingAttempt("old", cp, next, true); err != nil || changed {
		t.Fatalf("old token completed newer attempt: %v %v", changed, err)
	}
	if n, ok, err := db.ReserveGroundingAttemptOnce("source", "new", 3); err != nil || !ok || n != 2 {
		t.Fatalf("new budget was cleared: %d %v %v", n, ok, err)
	}
}

func TestSupersededGroundingAttemptTokenCannotResume(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, ok, err := db.ReserveGroundingAttemptOnce("source", "old", 3); err != nil || !ok {
		t.Fatalf("old: %v %v", ok, err)
	}
	if _, ok, err := db.ReserveGroundingAttemptOnce("source", "new", 3); err != nil || !ok {
		t.Fatalf("new: %v %v", ok, err)
	}
	if _, ok, err := db.ReserveGroundingAttemptOnce("source", "old", 3); err != nil || ok {
		t.Fatalf("superseded attempt resumed: %v %v", ok, err)
	}
}

func TestCompletedGroundingTokenCannotBeReusedWhenBudgetRetained(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cp := ProcessingCheckpoint{SourceID: "source", InputKey: "input", Payload: "attempt", RetryAt: time.Now().UTC()}
	if err := db.PutProcessingCheckpoint(cp); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.ReserveGroundingAttemptOnce("source", "done", 3); err != nil || !ok {
		t.Fatalf("reserve: %v %v", ok, err)
	}
	next := cp
	next.Payload = "rejected-verdict-retained"
	if changed, err := db.CompleteGroundingAttempt("done", cp, next, false); err != nil || !changed {
		t.Fatalf("completion: %v %v", changed, err)
	}
	if _, ok, err := db.ReserveGroundingAttemptOnce("source", "done", 3); err != nil || ok {
		t.Fatalf("completed attempt token reused: %v %v", ok, err)
	}
	if n, ok, err := db.ReserveGroundingAttemptOnce("source", "next", 3); err != nil || !ok || n != 2 {
		t.Fatalf("retained budget wrong: %d %v %v", n, ok, err)
	}
}

func TestConcurrentIncidentIdentityClaimsHaveOneOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incident-race.db")
	firstDB, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer firstDB.Close()
	secondDB, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer secondDB.Close()
	type result struct {
		ok  bool
		err error
	}
	results := make(chan result, 2)
	for i, db := range []*DB{firstDB, secondDB} {
		go func(i int, db *DB) {
			id := fmt.Sprintf("source-%d", i)
			work := SourceBatchWork{SourceID: id, Stage: "assembly", InputKey: id, RequestKey: id, Payload: id}
			_, ok, err := db.ClaimSourceBatchWorkWithIdentities(work, []string{"same-incident"})
			results <- result{ok, err}
		}(i, db)
	}
	owners := 0
	for range 2 {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		if r.ok {
			owners++
		}
	}
	if owners != 1 {
		t.Fatalf("incident has %d owners", owners)
	}
}

func TestGroundingAttemptClearRefusesOutstandingBatchAndClearsTokensAtomically(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, ok, err := db.ReserveGroundingAttemptOnce("source", "token", 3); err != nil || !ok {
		t.Fatalf("reserve: %v %v", ok, err)
	}
	work := SourceBatchWork{SourceID: "source", Stage: "grounding", InputKey: "input", RequestKey: "paid", Payload: "snapshot"}
	if _, ok, err := db.ClaimSourceBatchWork(work); err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	if err := db.ClearGroundingAttempts("source"); err == nil {
		t.Fatal("cleared budget while a grounding batch was outstanding")
	}
	if n, ok, err := db.ReserveGroundingAttemptOnce("source", "token", 3); err != nil || !ok || n != 1 {
		t.Fatalf("outstanding attempt changed: %d %v %v", n, ok, err)
	}
	if err := db.PutLLMCache(work.RequestKey, `{"score":4}`); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.ResolveSourceBatchWork(work); err != nil || !ok {
		t.Fatalf("resolve: %v %v", ok, err)
	}
	if err := db.ClearGroundingAttempts("source"); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := db.ReserveGroundingAttemptOnce("source", "new-token", 3); err != nil || !ok || n != 1 {
		t.Fatalf("budget did not clear: %d %v %v", n, ok, err)
	}
}

func TestGroundingAttemptCompletionRefusesOutstandingBatch(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cp := ProcessingCheckpoint{SourceID: "source", InputKey: "input", Payload: "attempt", RetryAt: time.Now().UTC()}
	if err := db.PutProcessingCheckpoint(cp); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.ReserveGroundingAttemptOnce("source", "token", 3); err != nil || !ok {
		t.Fatalf("reserve: %v %v", ok, err)
	}
	work := SourceBatchWork{SourceID: "source", Stage: "grounding", InputKey: "input", RequestKey: "paid", Payload: "snapshot"}
	if _, ok, err := db.ClaimSourceBatchWork(work); err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	next := cp
	next.Payload = "verdict"
	if changed, err := db.CompleteGroundingAttempt("token", cp, next, true); err == nil || changed {
		t.Fatalf("outstanding batch was completed: changed=%v err=%v", changed, err)
	}
	got, err := db.GetProcessingCheckpoint("source")
	if err != nil || got == nil || got.Payload != cp.Payload {
		t.Fatalf("checkpoint changed despite pending batch: %+v %v", got, err)
	}
}
