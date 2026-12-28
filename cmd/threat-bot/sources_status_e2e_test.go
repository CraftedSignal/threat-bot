package main

// Before-code end-to-end failures: the real built CLI omits recorded holds,
// differs from monitor output, initializes network clients, mutates/migrates a
// current SQLite database or creates a missing database despite read-only use.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/pipeline"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

func TestRecordedCheckpointStatusBuiltCLIReadOnly(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "threat-bot")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build real CLI: %v\n%s", err, out)
	}
	var calls atomic.Int64
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "no network calls permitted", http.StatusInternalServerError)
	}))
	defer trap.Close()
	dbPath, cfgPath := filepath.Join(dir, "bot.db"), filepath.Join(dir, "config.yaml")
	writeConfig := func(path string) {
		t.Helper()
		body := fmt.Sprintf("db: {path: %q}\nllm: {provider: ollama, endpoint: %q, model: fixture}\nmonitoring: {public_feed_url: %q, unbriefed_cve: {min_age: 6h}}\ngithub: {app_id: 1, installation_id: 2, private_key_path: %q}\npublish: {repo_slug: fixture/feed, feed_public_key: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', site_url: %q}\n", path, trap.URL, trap.URL, filepath.Join(dir, "must-not-read-private-key"), trap.URL)
		if err := os.WriteFile(cfgPath, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig(dbPath)
	db, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	const cve = "CVE-2099-9001"
	for _, item := range []scraper.RawItem{{SourceID: "oss-security:fixture-advisory", Source: "oss-security", Title: cve, Revision: "r1"}, {SourceID: "bluesky-discovery:fixture-post", Source: "bluesky-discovery", Title: cve, Revision: "r1"}} {
		payload, _ := json.Marshal(item)
		if err := db.CommitIngestion(item.Source, time.Time{}, []storage.IngestionCandidate{{SourceID: item.SourceID, Source: item.Source, Revision: "r1", Payload: string(payload)}}); err != nil {
			t.Fatal(err)
		}
		hold := "groundingfailure: {kind: omission_evidence_contract, detail: PRIVATE_DETAIL_SENTINEL}\n"
		if item.Source == "bluesky-discovery" {
			hold = "claimassessment: {outcome: unsupported, requestdigest: PRIVATE_REQUEST_SENTINEL}\n"
		}
		if err := db.PutProcessingCheckpoint(storage.ProcessingCheckpoint{SourceID: item.SourceID, InputKey: "PRIVATE_KEY_SENTINEL", Payload: fmt.Sprintf("item: {sourceid: %s, source: %s}\n%s", item.SourceID, item.Source, hold)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, source := range []string{"nvd", "pwn-watch"} {
		if err := db.MarkSeenRevision(source+":fixture", source, cve, "r1"); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	if err := db.SaveDigestState("unbriefed-cve:activated", now.Add(-8*time.Hour), "activated"); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	// Give the two displayed IDs a deterministic independent order.
	for i, id := range []string{"oss-security:fixture-advisory", "bluesky-discovery:fixture-post"} {
		if _, err := raw.Exec(`UPDATE ingestion_candidates SET queued_at=? WHERE source_id=?`, now.Add(-7*time.Hour+time.Duration(i)*time.Minute).UTC().Format(time.RFC3339Nano), id); err != nil {
			t.Fatal(err)
		}
	}
	var monitorLog bytes.Buffer
	m := pipeline.NewUnbriefedCVEMonitor(db, config.UnbriefedCVEConfig{}, slog.New(slog.NewJSONHandler(&monitorLog, nil)))
	if err := m.Check(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	// A documented read-only CLI must preserve this journal choice as well as
	// all schema/data bytes. storage.Open would migrate/change journal mode.
	if _, err := raw.Exec(`PRAGMA journal_mode=DELETE`); err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()
	before, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "-config", cfgPath, "sources", "unbriefed-cves")
	output, runErr := cmd.CombinedOutput()
	if runErr != nil {
		t.Fatalf("read-only CLI: %v\n%s", runErr, output)
	}
	t.Logf("built CLI output:\n%smonitor output:\n%s", output, monitorLog.String())
	if evidence := os.Getenv("STATUS_EVIDENCE_DIR"); evidence != "" {
		if err := os.MkdirAll(evidence, 0700); err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string][]byte{"status-built-cli.txt": output, "status-built-cli-monitor.jsonl": monitorLog.Bytes()} {
			if err := os.WriteFile(filepath.Join(evidence, name), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	const want = `[{"source_id":"oss-security:fixture-advisory","recorded_state":"recorded_hold","reasons":["grounding_evidence_contract"]},{"source_id":"bluesky-discovery:fixture-post","recorded_state":"recorded_hold","reasons":["discovery_claim_unsupported"]}]`
	var rec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(monitorLog.Bytes()), &rec); err != nil {
		t.Fatal(err)
	}
	if rec["checkpoint_statuses"] != want || rec["checkpoint_statuses_partial"] != false || !strings.Contains(string(output), "checkpoint_statuses="+want+" checkpoint_statuses_partial=false") {
		t.Errorf("built CLI and monitor must expose identical recorded holds; CLI=%s monitor=%s", output, monitorLog.String())
	}
	if !strings.Contains(string(output), "item_states=checkpointed=2 seen=2") || rec["item_states"] != "checkpointed=2 seen=2" || strings.Contains(string(output)+monitorLog.String(), "PRIVATE_") {
		t.Error("qualification/coarse state changed or stored prose leaked")
	}
	after, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(before) != sha256.Sum256(after) {
		t.Errorf("read-only built CLI changed database/schema/journal bytes: before=%x after=%x", sha256.Sum256(before), sha256.Sum256(after))
	}
	t.Logf("closed SQLite before=%x after=%x", sha256.Sum256(before), sha256.Sum256(after))
	missing := filepath.Join(dir, "must-not-create.db")
	writeConfig(missing)
	if out, err := exec.Command(binary, "-config", cfgPath, "sources", "unbriefed-cves").CombinedOutput(); err == nil {
		t.Errorf("missing DB must fail read-only, got success: %s", out)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("read-only CLI created missing database: %v", err)
	}
	if calls.Load() != 0 {
		t.Errorf("diagnostics made %d network/model/publisher calls", calls.Load())
	}
}
