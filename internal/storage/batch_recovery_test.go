package storage

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/batchrecovery"
)

func recoveryFixture(t *testing.T) (*DB, batchrecovery.Plan, string) {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now().UTC()
	job := "projects/123/locations/eu/batchPredictionJobs/456"
	payload := `{"SourceID":"nvd:CVE-2026-1234"}`
	p := batchrecovery.Plan{Version: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Project: "123", ProviderProject: "123", Location: "eu", Model: "gemini-test", Bucket: "private-batch", EvidenceSHA256: strings.Repeat("a", 64), Items: []batchrecovery.Item{{SourceID: "nvd:CVE-2026-1234", Revision: "revision", PayloadSHA256: batchrecovery.Digest([]byte(payload)), RequestKey: strings.Repeat("b", 64), EvidenceKey: strings.Repeat("e", 64), SchemaSHA256: strings.Repeat("c", 64), ExpectedReference: batchrecovery.ReviewPrefix + job, Job: batchrecovery.JobProof{Name: job, Model: "publishers/google/models/gemini-test", State: "JOB_STATE_SUCCEEDED", OutputURI: "gs://private-batch/output/original/result", CheckedAt: now}}}}
	if err := db.CommitIngestion("", time.Time{}, []IngestionCandidate{{SourceID: p.Items[0].SourceID, Revision: "revision", Payload: payload}}); err != nil {
		t.Fatal(err)
	}
	if err := db.PutBatchJob([]string{p.Items[0].RequestKey}, p.Items[0].ExpectedReference); err != nil {
		t.Fatal(err)
	}
	raw, _ := batchrecovery.Encode(p)
	return db, p, string(raw)
}

func TestBatchRecoveryAtomicIdempotentAndAppendOnly(t *testing.T) {
	db, p, raw := recoveryFixture(t)
	sha := batchrecovery.Digest([]byte(raw))
	approval := batchrecovery.Approval{Operator: "operator@example.test", Reference: "review:approved-plan"}
	var wg sync.WaitGroup
	results := make(chan bool, 2)
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := db.ClaimBatchRecovery(p, raw, sha, approval, "creating:20261212-090000-12345678")
			results <- ok
			errs <- err
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	n := 0
	for v := range results {
		if v {
			n++
		}
	}
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n != 1 {
		t.Fatalf("claims=%d", n)
	}
	if err := db.DeleteBatchJob([]string{p.Items[0].RequestKey}); err != nil {
		t.Fatal(err)
	} // normal typed result completion may consume association
	if ok, err := db.ClaimBatchRecovery(p, raw, sha, approval, "creating:another"); err != nil || ok {
		t.Fatalf("repeated execution=%v %v", ok, err)
	}
	for _, sql := range []string{"DELETE FROM batch_recovery_audit", "UPDATE batch_recovery_audit SET plan_sha256='changed'"} {
		if _, err := db.db.Exec(sql); err == nil {
			t.Fatal("audit mutated")
		}
	}
}

func TestBatchRecoveryRejectsChangedOrAcceptedWork(t *testing.T) {
	for _, tc := range []struct {
		name, sql string
		args      func(batchrecovery.Item) []any
	}{
		{"payload", "UPDATE ingestion_candidates SET payload='changed'", nil},
		{"reference", "UPDATE llm_batch_jobs SET job_name='projects/123/locations/eu/batchPredictionJobs/new'", nil},
		{"cache", "INSERT INTO llm_cache VALUES(?,'{}',CURRENT_TIMESTAMP)", func(i batchrecovery.Item) []any { return []any{i.RequestKey} }},
		{"checkpoint", "INSERT INTO processing_checkpoints VALUES(?,'input','{}','')", func(i batchrecovery.Item) []any { return []any{i.SourceID} }},
		{"seen_revision", "INSERT INTO seen_items VALUES(?,'nvd','title',CURRENT_TIMESTAMP);", func(i batchrecovery.Item) []any { return []any{i.SourceID} }},
		{"draft", "INSERT INTO drafts(id,source,source_ids,brief_yaml,created_at) VALUES('draft','nvd',?,'brief',CURRENT_TIMESTAMP)", func(i batchrecovery.Item) []any { return []any{`["` + i.SourceID + `"]`} }},
		{"index", "INSERT INTO content_index(source_id,cve_id,draft_id,source,created_at) VALUES('other','CVE-2026-1234','draft','nvd',CURRENT_TIMESTAMP)", nil},
		{"outbox", "INSERT INTO publish_outbox(brief_id,kind,seq,enqueued_at,brief_yaml) VALUES('brief','new',1,CURRENT_TIMESTAMP,'CVE-2026-1234')", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, p, raw := recoveryFixture(t)
			var args []any
			if tc.args != nil {
				args = tc.args(p.Items[0])
			}
			if _, err := db.db.Exec(tc.sql, args...); err != nil {
				t.Fatal(err)
			}
			if tc.name == "seen_revision" {
				if _, err := db.db.Exec("INSERT INTO seen_revisions VALUES(?,?)", p.Items[0].SourceID, p.Items[0].Revision); err != nil {
					t.Fatal(err)
				}
			}
			if ok, err := db.ClaimBatchRecovery(p, raw, batchrecovery.Digest([]byte(raw)), batchrecovery.Approval{Operator: "operator", Reference: "approval"}, "creating:test"); err == nil || ok {
				t.Fatalf("unsafe claim=%v %v", ok, err)
			}
			var n int
			_ = db.db.QueryRow("SELECT COUNT(*) FROM batch_recovery_audit").Scan(&n)
			if n != 0 {
				t.Fatal("partial audit committed")
			}
		})
	}
}

func TestOpenReadOnlyDoesNotMigrateOrWrite(t *testing.T) {
	db, p, _ := recoveryFixture(t)
	var filename string
	if err := db.db.QueryRow("SELECT file FROM pragma_database_list WHERE name='main'").Scan(&filename); err != nil {
		t.Fatal(err)
	}
	ro, err := OpenReadOnly(filename)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ro.Close() }()
	if _, err := ro.BatchRecoveryCandidate(p.Items[0]); err != nil {
		t.Fatal(err)
	}
	if err := ro.PutBatchJob([]string{"unsafe"}, "unsafe"); err == nil {
		t.Fatal("read-only database accepted write")
	}
}

func TestOpenReadOnlyDoesNotCreateMissingDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	if db, err := OpenReadOnly(path); err == nil {
		_ = db.Close()
		t.Fatal("missing database opened")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("read-only open created database: %v", err)
	}
}

func TestBatchRecoveryMultipleItemsRollbackAndPreserveQuarantine(t *testing.T) {
	db, p, _ := recoveryFixture(t)
	if err := db.QuarantinePipelineItem(p.Items[0].SourceID, "nvd", "title", "original rejected candidate", "original grounding hold"); err != nil {
		t.Fatal(err)
	}
	second := p.Items[0]
	second.SourceID = "nvd:CVE-2026-5678"
	second.RequestKey = strings.Repeat("d", 64)
	if err := db.CommitIngestion("", time.Time{}, []IngestionCandidate{{SourceID: second.SourceID, Revision: second.Revision, Payload: `changed input`}}); err != nil {
		t.Fatal(err)
	}
	if err := db.PutBatchJob([]string{second.RequestKey}, second.ExpectedReference); err != nil {
		t.Fatal(err)
	}
	p.Items = append(p.Items, second)
	raw, _ := batchrecovery.Encode(p)
	if ok, err := db.ClaimBatchRecovery(p, string(raw), batchrecovery.Digest(raw), batchrecovery.Approval{Operator: "operator", Reference: "approval"}, "creating:test"); err == nil || ok {
		t.Fatalf("partial scope claimed: %v %v", ok, err)
	}
	for _, item := range p.Items {
		ref, _, err := db.GetBatchJob(item.RequestKey)
		if err != nil || ref != item.ExpectedReference {
			t.Fatal("partial reference mutation")
		}
	}
	payload, reason, exists, err := db.PipelineQuarantineEvidence(p.Items[0].SourceID)
	if err != nil || !exists || payload != "original rejected candidate" || reason != "original grounding hold" {
		t.Fatal("original quality evidence changed")
	}
}
