package main

// Before-code fixture: build and invoke the actual CLI against closed scratch
// SQLite. New tables are seeded with synthetic retained candidates only.
import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

func TestSourceReviewsBuiltCLIPrivateDurableAndCAS(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "threat-bot")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	var calls atomic.Int64
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); http.Error(w, "unexpected network", 500) }))
	defer trap.Close()
	dbPath, cfgPath := filepath.Join(dir, "bot.db"), filepath.Join(dir, "config.yaml")
	cfg := fmt.Sprintf("db: {path: %q}\nllm: {provider: ollama, endpoint: %q, model: fixture}\n", dbPath, trap.URL)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	d, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Close()
	probe, probeErr := exec.Command(binary, "-config", cfgPath, "sources", "review", "list").CombinedOutput()
	if evidence := os.Getenv("RECOVERY_EVIDENCE_DIR"); evidence != "" {
		_ = os.MkdirAll(evidence, 0700)
		_ = os.WriteFile(filepath.Join(evidence, "review-cli-dispatch.txt"), probe, 0600)
	}
	if probeErr != nil {
		t.Fatalf("actual built CLI lacks read-only review command: %v\n%s", probeErr, probe)
	}
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, rev := range []string{"r1", "r2"} {
		payload, _ := json.Marshal(map[string]any{"version": 1, "kind": "grounding_contract", "source_id": "fixture:same", "source": "fixture", "revision": rev, "input_key": "input", "attempt_id": "attempt", "reason": "unknown", "subcode": "unknown", "candidate": "item: {sourceid: 'fixture:same', source: fixture, revision: " + rev + "}\nbriefyaml: PRIVATE_RETAINED_CANDIDATE\n"})
		id := fmt.Sprintf("%x", sha256.Sum256(payload))
		ids = append(ids, id)
		if _, err := raw.Exec(`INSERT INTO source_reviews(id,source_id,source,revision,input_key,attempt_id,payload,payload_sha256,kind,disposition,observed_at,created_at,resolved_at) VALUES(?,'fixture:same','fixture',?,'input','attempt',?,?,'grounding_contract','open_technical','2000-01-01T00:00:00Z','2000-01-01T00:00:00Z','')`, id, rev, string(payload), id); err != nil {
			t.Fatalf("durable source review migration absent: %v", err)
		}
	}
	if _, err := raw.Exec(`PRAGMA journal_mode=DELETE`); err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()
	run := func(args ...string) ([]byte, error) {
		return exec.Command(binary, append([]string{"-config", cfgPath, "sources", "review"}, args...)...).CombinedOutput()
	}
	before, _ := os.ReadFile(dbPath)
	listed, err := run("list", "--limit", "1")
	if err != nil {
		t.Fatalf("new read-only review list unavailable: %v %s", err, listed)
	}
	var page struct {
		Reviews []map[string]any `json:"reviews"`
		Next    string           `json:"next_after"`
	}
	if err := json.Unmarshal(listed, &page); err != nil || len(page.Reviews) != 1 || page.Next == "" {
		t.Fatalf("bounded deterministic keyset page: %s %v", listed, err)
	}
	next, err := run("list", "--limit", "1", "--after", page.Next)
	if err != nil {
		t.Fatal(err, string(next))
	}
	var final map[string]any
	_ = json.Unmarshal(next, &final)
	if final["next_after"] != "" {
		t.Fatal("second assessment unreachable or wrong pagination", string(next))
	}
	exported := filepath.Join(dir, "export")
	shown, err := run("show", "--out", exported, ids[0])
	if err != nil {
		t.Fatal(err, string(shown))
	}
	if strings.Contains(string(shown), "PRIVATE_") {
		t.Fatal("private candidate leaked to stdout")
	}
	candidate, err := os.ReadFile(filepath.Join(exported, "review.json"))
	if err != nil || !strings.Contains(string(candidate), "PRIVATE_RETAINED_CANDIDATE") {
		t.Fatal("private retained candidate export absent", err)
	}
	info, _ := os.Stat(filepath.Join(exported, "review.json"))
	if info.Mode().Perm() != 0600 {
		t.Fatal("public export permissions")
	}
	preview, err := run("resolve", ids[0])
	if err != nil {
		t.Fatal(err, string(preview))
	}
	after, _ := os.ReadFile(dbPath)
	if sha256.Sum256(before) != sha256.Sum256(after) {
		t.Fatal("list/show/preview mutated SQLite/schema/journal")
	}
	if out, err := run("resolve", "--apply", "--expect-sha256", ids[0], "--operator", "fixture", "--reason", "human assessment", "--receipt-dir", exported, ids[0]); err == nil {
		t.Fatal("existing receipt directory accepted without fresh durable receipts", string(out))
	}
	receiptDir := filepath.Join(dir, "receipt")
	args := []string{"resolve", "--apply", "--expect-sha256", ids[0], "--operator", "fixture", "--reason", "human source assessment", "--receipt-dir", receiptDir, ids[0]}
	applied, err := run(args...)
	if err != nil {
		t.Fatal(err, string(applied))
	}
	raw, _ = sql.Open("sqlite", dbPath)
	defer raw.Close()
	var disposition, receiptPath, receiptSHA string
	var n int
	if err := raw.QueryRow(`SELECT disposition FROM source_reviews WHERE id=?`, ids[0]).Scan(&disposition); err != nil || disposition != "operator_closed" {
		t.Fatal("resolution not committed", err)
	}
	if err := raw.QueryRow(`SELECT COUNT(*),receipt_path,receipt_sha256 FROM source_review_decisions WHERE review_id=?`, ids[0]).Scan(&n, &receiptPath, &receiptSHA); err != nil || n != 1 {
		t.Fatal("missing decision audit", err)
	}
	receipt, err := os.ReadFile(receiptPath)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(receipt)) != receiptSHA {
		t.Fatal("decision receipt not actually durable/bound", err)
	}
	if out, err := run(args...); err == nil {
		t.Fatal("repeated decision accepted", string(out))
	}
	if err := raw.QueryRow(`SELECT COUNT(*) FROM source_review_decisions`).Scan(&n); err != nil || n != 1 {
		t.Fatal("duplicate audit", n, err)
	}
	if err := raw.QueryRow(`SELECT disposition FROM source_reviews WHERE id=?`, ids[1]).Scan(&disposition); err != nil || disposition != "open_technical" {
		t.Fatal("exact-ID resolution closed another revision")
	}
	if _, err := raw.Exec(`CREATE TRIGGER fail_decision BEFORE INSERT ON source_review_decisions BEGIN SELECT RAISE(ABORT,'injected decision failure'); END`); err != nil {
		t.Fatal(err)
	}
	args[len(args)-1] = ids[1]
	args[3] = ids[1]
	args[9] = filepath.Join(dir, "failure-receipt")
	if out, err := run(args...); err == nil {
		t.Fatal("failed decision accepted", string(out))
	}
	if err := raw.QueryRow(`SELECT disposition FROM source_reviews WHERE id=?`, ids[1]).Scan(&disposition); err != nil || disposition != "open_technical" {
		t.Fatal("audit failure closed review")
	}
	if calls.Load() != 0 {
		t.Fatalf("review commands made %d network calls", calls.Load())
	}
	if evidence := os.Getenv("RECOVERY_EVIDENCE_DIR"); evidence != "" {
		_ = os.MkdirAll(evidence, 0700)
		_ = os.WriteFile(filepath.Join(evidence, "review-cli-list.json"), listed, 0600)
		_ = os.WriteFile(filepath.Join(evidence, "review-cli-show.json"), shown, 0600)
		_ = os.WriteFile(filepath.Join(evidence, "review-cli-preview.json"), preview, 0600)
		_ = os.WriteFile(filepath.Join(evidence, "review-cli-applied.json"), applied, 0600)
	}
	t.Logf("real CLI proof: list/next/show/preview readonly, exact resolution receipt bound, calls=%d at%s", calls.Load(), time.Now().UTC().Format(time.RFC3339))
}
