package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/batchrecovery"
	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/pipeline"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

func TestRecoveryPlanBindsCurrentExtractionWithoutNetwork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	item := scraper.RawItem{SourceID: "nvd:CVE-2026-1234", Source: "nvd", Title: "Retained source", Content: "Retained public source evidence"}
	payload, _ := json.Marshal(item)
	req := pipeline.ExtractionRecoveryRequest(item)
	key, schema := llm.RequestIdentity("gemini-test", req)
	job := "projects/123/locations/eu/batchPredictionJobs/456"
	now := time.Now().UTC()
	selected := batchrecovery.Item{SourceID: item.SourceID, Revision: item.ContentRevision(), RequestKey: key, ExpectedReference: batchrecovery.ReviewPrefix + job, Job: batchrecovery.JobProof{Name: job, Model: "publishers/google/models/gemini-test", State: "JOB_STATE_SUCCEEDED", OutputURI: "gs://private-batch/output/original/result", CheckedAt: now}}
	if err := db.CommitIngestion("", time.Time{}, []storage.IngestionCandidate{{SourceID: item.SourceID, Revision: selected.Revision, Source: item.Source, Payload: string(payload)}}); err != nil {
		t.Fatal(err)
	}
	if err := db.PutBatchJob([]string{key}, selected.ExpectedReference); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.LLM.Project = "project-name"
	cfg.LLM.Location = "eu"
	cfg.LLM.Model = "gemini-test"
	cfg.LLM.Batch.Bucket = "private-batch"
	ro, err := storage.OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ro.Close() }()
	p, err := prepareRecoveryPlan(ro, cfg, []batchrecovery.Item{selected}, strings.Repeat("a", 64), now)
	if err != nil {
		t.Fatal(err)
	}
	if p.Items[0].PayloadSHA256 != batchrecovery.Digest(payload) || p.Items[0].SchemaSHA256 != schema || p.Project != "project-name" || p.ProviderProject != "123" {
		t.Fatalf("incomplete binding: %+v", p)
	}
	for _, bad := range []string{"model", "schema", "payload", "key", "revision", "evidence"} {
		t.Run(bad, func(t *testing.T) {
			copy := selected
			switch bad {
			case "model":
				cfg.LLM.Model = "different"
				defer func() { cfg.LLM.Model = "gemini-test" }()
			case "schema":
				copy.SchemaSHA256 = strings.Repeat("f", 64)
			case "payload":
				copy.PayloadSHA256 = strings.Repeat("f", 64)
			case "key":
				copy.RequestKey = strings.Repeat("f", 64)
			case "revision":
				copy.Revision = "newer"
			case "evidence":
				copy.EvidenceKey = strings.Repeat("f", 64)
			}
			if _, err := prepareRecoveryPlan(ro, cfg, []batchrecovery.Item{copy}, strings.Repeat("a", 64), now); err == nil {
				t.Fatal("drift accepted")
			}
		})
	}
	// Exercise the actual CLI with a cold database, not just its pure builder.
	_ = ro.Close()
	_ = db.Close()
	dir := filepath.Dir(path)
	configFile := filepath.Join(dir, "config.yaml")
	selectionFile := filepath.Join(dir, "selection.json")
	evidenceFile := filepath.Join(dir, "evidence.json")
	planFile := filepath.Join(dir, "plan.json")
	configuration := fmt.Sprintf("db:\n  path: %q\nllm:\n  provider: vertexai\n  project: project-name\n  location: eu\n  model: gemini-test\n  batch:\n    enabled: true\n    bucket: private-batch\n    poll_interval: 30s\n    max_wait: 15m\n", path)
	selectionBytes, _ := json.Marshal([]batchrecovery.Item{selected})
	for name, raw := range map[string][]byte{configFile: []byte(configuration), selectionFile: selectionBytes, evidenceFile: []byte(`{"terminal_output_missing":true}`)} {
		if err := os.WriteFile(name, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	previousConfig := flagConfig
	flagConfig = configFile
	t.Cleanup(func() { flagConfig = previousConfig })
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runBatchRecovery([]string{"prepare", "--selection", selectionFile, "--evidence", evidenceFile}, &output); err != nil {
		t.Fatal(err)
	}
	planBytes := append([]byte(nil), output.Bytes()...)
	sha := batchrecovery.Digest(planBytes)
	if err := os.WriteFile(planFile, planBytes, 0600); err != nil {
		t.Fatal(err)
	}
	checkArgs := []string{"check", "--plan", planFile, "--expect-sha256", sha, "--evidence", evidenceFile}
	output.Reset()
	if err := runBatchRecovery(checkArgs, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"current_input_matches":true`) {
		t.Fatal("current-input proof missing")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("read-only CLI changed database")
	}
	if err := os.WriteFile(planFile, append(planBytes, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runBatchRecovery(checkArgs, new(bytes.Buffer)); err == nil {
		t.Fatal("CLI accepted exact-hash tampering")
	}
	if err := os.WriteFile(planFile, planBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configFile, []byte(strings.ReplaceAll(configuration, "model: gemini-test", "model: other-model")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runBatchRecovery(checkArgs, new(bytes.Buffer)); err == nil {
		t.Fatal("CLI accepted configured-model drift")
	}
	if err := os.WriteFile(configFile, []byte(configuration), 0600); err != nil {
		t.Fatal(err)
	}
	// Simulate a normal typed result consuming the live reference. The durable
	// audited approval still makes repeated execute a no-op, without cloud auth.
	approved, err := batchrecovery.Decode(planBytes, sha, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	writer, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Close() }()
	if ok, err := writer.ClaimBatchRecovery(approved, string(planBytes), sha, batchrecovery.Approval{Operator: "operator", Reference: "approval"}, "creating:test"); err != nil || !ok {
		t.Fatalf("offline fixture claim: %v %v", ok, err)
	}
	if err := writer.PutLLMCache(key, `{"Summary":"typed accepted extraction"}`); err != nil {
		t.Fatal(err)
	}
	if err := writer.DeleteBatchJob([]string{key}); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := runBatchRecovery([]string{"execute", "--apply", "--plan", planFile, "--expect-sha256", sha, "--evidence", evidenceFile, "--operator", "operator", "--approval", "approval"}, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"already_attempted":true`) {
		t.Fatal("consumed association enabled another execute")
	}
}

func TestRecoveryExecuteRequiresExactHashAndExplicitApprovalBeforeConfigOrDB(t *testing.T) {
	for _, args := range [][]string{
		{"execute"},
		{"execute", "--apply", "--plan", "missing", "--expect-sha256", strings.Repeat("a", 64)},
		{"execute", "--apply", "--plan", "missing", "--expect-sha256", strings.Repeat("a", 64), "--operator", "operator", "--approval", "review"},
	} {
		if err := runBatchRecovery(args, new(bytes.Buffer)); err == nil {
			t.Fatal("unsafe execute accepted")
		}
	}
}

func TestReadRecoveryFileIsBounded(t *testing.T) {
	p := filepath.Join(t.TempDir(), "oversized")
	if err := os.WriteFile(p, []byte(strings.Repeat("a", batchrecovery.MaxPlanBytes+1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRecoveryFile(p, batchrecovery.MaxPlanBytes); err == nil {
		t.Fatal("unbounded plan read")
	}
}

func TestRecoveryClaimRechecksHandledSameEvidenceAcrossDifferentRevision(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	input := scraper.RawItem{SourceID: "nvd:CVE-2026-1234", Source: "nvd", Title: "Retained input", Content: "Original source evidence unchanged"}
	payload, _ := json.Marshal(input)
	req := pipeline.ExtractionRecoveryRequest(input)
	key, _ := llm.RequestIdentity("gemini-test", req)
	now := time.Now().UTC()
	job := "projects/123/locations/eu/batchPredictionJobs/456"
	item := batchrecovery.Item{SourceID: input.SourceID, Revision: input.ContentRevision(), RequestKey: key, ExpectedReference: batchrecovery.ReviewPrefix + job, Job: batchrecovery.JobProof{Name: job, Model: "publishers/google/models/gemini-test", State: "JOB_STATE_SUCCEEDED", OutputURI: "gs://private-batch/output/original/result", CheckedAt: now}}
	if err := db.CommitIngestion("", time.Time{}, []storage.IngestionCandidate{{SourceID: item.SourceID, Revision: item.Revision, Source: input.Source, Payload: string(payload)}}); err != nil {
		t.Fatal(err)
	}
	if err := db.PutBatchJob([]string{key}, item.ExpectedReference); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.LLM.Project = "project-name"
	cfg.LLM.Location = "eu"
	cfg.LLM.Model = "gemini-test"
	cfg.LLM.Batch.Bucket = "private-batch"
	p, err := prepareRecoveryPlan(db, cfg, []batchrecovery.Item{item}, strings.Repeat("a", 64), now)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := batchrecovery.Encode(p)
	sha := batchrecovery.Digest(raw)
	// This completion lands after the CLI check, while the retained row and
	// original paid review reference remain unchanged.
	if err := db.MarkSeenRevision(input.SourceID, input.Source, input.Title, "different-delivery-revision", input.EvidenceRevision()); err != nil {
		t.Fatal(err)
	}
	if claimed, err := db.ClaimBatchRecovery(p, string(raw), sha, batchrecovery.Approval{Operator: "operator", Reference: "approval"}, "creating:test"); err == nil || claimed {
		t.Fatalf("handled identical evidence bought another intent: claimed=%v err=%v", claimed, err)
	}
	if exists, err := db.ExistingBatchRecovery(p, sha); err != nil || exists {
		t.Fatal("rejected claim left an audit")
	}
	if ref, _, err := db.GetBatchJob(key); err != nil || ref != item.ExpectedReference {
		t.Fatal("rejected claim changed original reference")
	}
}
