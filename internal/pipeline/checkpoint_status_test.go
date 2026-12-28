package pipeline

// Incident regression failure modes, written before production changes:
// missing or inconsistent CLI/alert diagnostics; factual conclusions inferred
// from checker-contract metadata; leaked payload/error prose; retry timestamps
// hiding holds; malformed/oversized/mismatched/missing/unreadable checkpoints
// suppressing alerts; diagnostic writes; unbounded reads or duplicate shared
// reads; changed qualification, coarse states, baseline or re-alert behavior.
// Every fixture is synthetic. The real monitor and SQLite storage are used.

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
	"modernc.org/sqlite"
)

const recordedFixtureCVE = "CVE-2099-9001"

func statusFixtureCheckpoint(t *testing.T, f *unbriefedFixture, id, source, title, payload string, retry time.Time) {
	t.Helper()
	f.queue(id, source, title)
	if err := f.db.PutProcessingCheckpoint(storage.ProcessingCheckpoint{SourceID: id, InputKey: "PRIVATE_INPUT_SENTINEL", Payload: payload, RetryAt: retry}); err != nil {
		t.Fatal(err)
	}
}

func statusFixtureSQL(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func statusExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

// Snapshot every logical table, excluding only the monitor's existing clock
// bookkeeping. Any draft, checkpoint, reservation, queue or outbox write fails.
func statusFixtureSnapshot(t *testing.T, db *sql.DB) string {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name<>'digest_state' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	var snapshot []string
	for _, name := range names {
		r, err := db.Query(`SELECT * FROM "` + strings.ReplaceAll(name, `"`, `""`) + `"`)
		if err != nil {
			t.Fatal(err)
		}
		cols, err := r.Columns()
		if err != nil {
			t.Fatal(err)
		}
		var records []string
		for r.Next() {
			values := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range values {
				ptrs[i] = &values[i]
			}
			if err := r.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(values)
			if err != nil {
				t.Fatal(err)
			}
			records = append(records, string(b))
		}
		if err := r.Err(); err != nil {
			t.Fatal(err)
		}
		_ = r.Close()
		sort.Strings(records)
		snapshot = append(snapshot, name+":"+strings.Join(records, "\n"))
	}
	return strings.Join(snapshot, "\n")
}

func statusEvidence(t *testing.T, name, body string) {
	t.Helper()
	if dir := os.Getenv("STATUS_EVIDENCE_DIR"); dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRecordedCheckpointStatusSQLite(t *testing.T) {
	const identity = "item:\n  sourceid: fixture-cp\n  source: fixture-a\n"
	cases := []struct {
		name, payload, state, reasons string
		retryHours                    float64
		invalidRetry                  bool
	}{
		{"contract metadata is not factual defect", identity + "groundingfailure:\n  kind: omission_evidence_contract\n  detail: PRIVATE_DETAIL_SENTINEL\n  requestdigest: PRIVATE_REQUEST_SENTINEL\nissues: [PRIVATE_ISSUE_SENTINEL]\n", "recorded_hold", `["grounding_evidence_contract"]`, 0, false},
		{"old policy is not current compatibility verdict", identity + "policykey: PRIVATE_OLD_POLICY\nevidencekey: PRIVATE_OLD_EVIDENCE\ngroundingfailure: {kind: omission_evidence_contract}\n", "recorded_hold", `["grounding_evidence_contract"]`, 0, false},
		{"unsupported social claim", identity + "claimassessment:\n  outcome: unsupported\n  requestdigest: PRIVATE_REQUEST_SENTINEL\n", "recorded_hold", `["discovery_claim_unsupported"]`, 0, false},
		{"editorial hold", identity + "reviewhold: true\n", "recorded_hold", `["editorial_review"]`, 0, false},
		{"all holds precede future retry", identity + "reviewhold: true\ngroundingfailure: {kind: omission_evidence_contract}\nclaimassessment: {outcome: unsupported}\n", "recorded_hold", `["discovery_claim_unsupported","editorial_review","grounding_evidence_contract"]`, 9, false},
		{"unknown grounding kind is finite", identity + "groundingfailure: {kind: PRIVATE_KIND_SENTINEL}\n", "recorded_hold", `["grounding_hold_unknown"]`, 0, false},
		{"unknown assessment is uncertain", identity + "claimassessment: {outcome: PRIVATE_OUTCOME_SENTINEL}\n", "recorded_unknown", `["claim_assessment_unknown"]`, 0, false},
		{"future retry is only timestamp fact", identity, "retry_scheduled", `[]`, 9, false},
		{"past retry is only timestamp fact", identity, "retry_due", `[]`, 1, false},
		{"zero retry is not provider ownership", identity + "groundingdeferredstage: PRIVATE_STAGE_SENTINEL\n", "saved_unscheduled", `[]`, 0, false},
		{"pending assessment is not remote proof", identity + "claimassessment: {outcome: pending, batchpending: true}\n", "saved_unscheduled", `[]`, 0, false},
		{"accepted assessment is only saved state", identity + "claimassessment: {outcome: accepted}\n", "saved_unscheduled", `[]`, 0, false},
		{"transient assessment is only saved state", identity + "claimassessment: {outcome: transient}\n", "saved_unscheduled", `[]`, 0, false},
		{"malformed YAML", "item: [PRIVATE_YAML_SENTINEL", "recorded_unknown", `["checkpoint_payload_invalid"]`, 0, false},
		{"scalar YAML", "PRIVATE_YAML_SENTINEL", "recorded_unknown", `["checkpoint_payload_invalid"]`, 0, false},
		{"malformed typed review metadata", identity + "reviewhold: PRIVATE_BOOL_SENTINEL\n", "recorded_unknown", `["checkpoint_payload_invalid"]`, 0, false},
		{"payload at exact bound is readable", identity + "briefyaml: " + strings.Repeat("x", (2<<20)-len(identity)-len("briefyaml: ")), "saved_unscheduled", `[]`, 0, false},
		{"oversized YAML", identity + "briefyaml: " + strings.Repeat("x", (2<<20)+1), "recorded_unknown", `["checkpoint_payload_too_large"]`, 0, false},
		{"missing identity", "{}", "recorded_unknown", `["checkpoint_source_mismatch"]`, 0, false},
		{"wrong source ID", "item: {sourceid: other, source: fixture-a}\nreviewhold: true\n", "recorded_unknown", `["checkpoint_source_mismatch"]`, 0, false},
		{"wrong source name", "item: {sourceid: fixture-cp, source: other}\nreviewhold: true\n", "recorded_unknown", `["checkpoint_source_mismatch"]`, 0, false},
		{"invalid retry time", identity, "recorded_unknown", `["retry_time_invalid"]`, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newUnbriefedFixture(t)
			retry := time.Time{}
			if tc.retryHours != 0 {
				retry = f.at(tc.retryHours)
			}
			statusFixtureCheckpoint(t, f, "fixture-cp", "fixture-a", recordedFixtureCVE, tc.payload, retry)
			f.reject("fixture-b", "fixture-b", recordedFixtureCVE)
			f.reject("fixture-c", "fixture-c", recordedFixtureCVE)
			sqlDB := statusFixtureSQL(t, f.path)
			if tc.invalidRetry {
				statusExec(t, sqlDB, `UPDATE processing_checkpoints SET retry_at='PRIVATE_RETRY_SENTINEL' WHERE source_id='fixture-cp'`)
			}
			before := statusFixtureSnapshot(t, sqlDB)
			m := f.monitor()
			qualifying, err := m.Qualifying(context.Background(), f.at(7))
			if err != nil || len(qualifying) != 1 {
				t.Fatalf("diagnostic changed qualification: cases=%d err=%v", len(qualifying), err)
			}
			want := fmt.Sprintf(`[{"source_id":"fixture-cp","recorded_state":%q,"reasons":%s`, tc.state, tc.reasons)
			if tc.state == "retry_scheduled" || tc.state == "retry_due" {
				want += fmt.Sprintf(`,"retry_at":%q`, retry.UTC().Format(time.RFC3339Nano))
			}
			want += `}]`
			got := f.check(m, 7)
			statusEvidence(t, "status-monitor-"+strings.ReplaceAll(tc.name, " ", "-")+".jsonl", f.log.String())
			if len(got) != 1 || got[0]["item_states"] != "checkpointed=1 seen=2" {
				t.Fatalf("diagnostic changed alert/coarse states: %v", got)
			}
			if got[0]["checkpoint_statuses"] != want || got[0]["checkpoint_statuses_partial"] != false {
				t.Errorf("recorded diagnostic: got %v; want statuses=%s partial=false", got[0], want)
			}
			fields := qualifying[0].Fields()
			for i := 0; i < len(fields); i += 2 {
				if key := fields[i].(string); strings.HasPrefix(key, "checkpoint_statuses") && !reflect.DeepEqual(got[0][key], fields[i+1]) {
					t.Errorf("CLI/log diagnostic parity: %s %v != %v", key, fields[i+1], got[0][key])
				}
			}
			if !strings.Contains(qualifying[0].String(), "checkpoint_statuses="+want) {
				t.Errorf("shared CLI rendering lacks recorded status: %s", qualifying[0])
			}
			if strings.Contains(f.log.String()+qualifying[0].String(), "PRIVATE_") {
				t.Error("stored diagnostic/payload prose leaked")
			}
			if after := statusFixtureSnapshot(t, sqlDB); after != before {
				t.Error("diagnostics changed work, draft, queue or publication rows")
			}
			if again := f.check(m, 8); len(again) != 0 {
				t.Error("diagnostics changed re-alert suppression")
			}
		})
	}
}

func TestRecordedCheckpointMissingAndReadFailureStillAlert(t *testing.T) {
	for _, kind := range []string{"missing", "read_failed"} {
		t.Run(kind, func(t *testing.T) {
			f := newUnbriefedFixture(t)
			statusFixtureCheckpoint(t, f, "fixture-cp", "fixture-a", recordedFixtureCVE, "item: {sourceid: fixture-cp, source: fixture-a}\nreviewhold: true\n", time.Time{})
			f.reject("fixture-b", "fixture-b", recordedFixtureCVE)
			f.reject("fixture-c", "fixture-c", recordedFixtureCVE)
			db := statusFixtureSQL(t, f.path)
			if kind == "missing" {
				// Simulate a row disappearing after evidence selection, at the
				// existing alert-clock write immediately before diagnostic reads.
				statusExec(t, db, `CREATE TRIGGER disappear_checkpoint AFTER INSERT ON digest_state WHEN NEW.digest_type='unbriefed-cve:CVE-2099-9001' BEGIN DELETE FROM processing_checkpoints; END`)
			} else {
				// The coarse existence join still works. Reading the payload is
				// a real SQLite failure; the raw SQL error must not escape.
				statusExec(t, db, `ALTER TABLE processing_checkpoints RENAME TO saved_checkpoints`)
				statusExec(t, db, `CREATE VIEW processing_checkpoints AS SELECT source_id,input_key,json_extract('PRIVATE_SQL_SENTINEL','$') AS payload,retry_at FROM saved_checkpoints`)
			}
			got := f.check(f.monitor(), 7)
			want := fmt.Sprintf(`[{"source_id":"fixture-cp","recorded_state":"recorded_unknown","reasons":["checkpoint_%s"]}]`, kind)
			if len(got) != 1 || got[0]["checkpoint_statuses"] != want || got[0]["item_states"] != "checkpointed=1 seen=2" {
				t.Errorf("diagnostic failure lost original alert or finite uncertainty: %v; want %s", got, want)
			}
			if strings.Contains(f.log.String(), "PRIVATE_") {
				t.Error("raw SQLite error leaked")
			}
		})
	}
}

func TestRecordedCheckpointReadsBoundedAndSharedPerInvocation(t *testing.T) {
	var reads atomic.Int64
	name := fmt.Sprintf("status_payload_reads_%d", time.Now().UnixNano())
	if err := sqlite.RegisterScalarFunction(name, 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		reads.Add(1)
		return args[0], nil
	}); err != nil {
		t.Fatal(err)
	}
	f := newUnbriefedFixture(t)
	var cves []string
	for i := 0; i < 8; i++ {
		cves = append(cves, fmt.Sprintf("CVE-2099-%d", 9100+i))
	}
	statusFixtureCheckpoint(t, f, "00-shared", "shared", strings.Join(cves, " "), "item: {sourceid: 00-shared, source: shared}\nreviewhold: true\n", time.Time{})
	for _, cve := range cves {
		for i := 0; i < 5; i++ {
			id, source := fmt.Sprintf("%s-%d", cve, i), fmt.Sprintf("source-%d", i)
			statusFixtureCheckpoint(t, f, id, source, cve, fmt.Sprintf("item: {sourceid: %s, source: %s}\nreviewhold: true\n", id, source), time.Time{})
		}
	}
	db := statusFixtureSQL(t, f.path)
	statusExec(t, db, `ALTER TABLE processing_checkpoints RENAME TO saved_checkpoints`)
	statusExec(t, db, `CREATE VIEW processing_checkpoints AS SELECT source_id,input_key,`+name+`(payload) AS payload,retry_at FROM saved_checkpoints`)
	m := f.monitor()
	got := f.check(m, 7)
	if len(got) != 5 || reads.Load() != 21 {
		t.Errorf("five reported cases should read shared+4*5 checkpoints once: logs=%d reads=%d", len(got), reads.Load())
	}
	for _, rec := range got {
		var statuses []map[string]any
		raw, _ := rec["checkpoint_statuses"].(string)
		if err := json.Unmarshal([]byte(raw), &statuses); err != nil || len(statuses) != 5 || rec["checkpoint_statuses_partial"] != true || rec["item_states"] != "checkpointed=6" {
			t.Errorf("bounded partial status/coarse state: %v parse=%v", rec, err)
		}
		ids := strings.Split(rec["source_item_ids"].(string), ",")
		for i, s := range statuses {
			if s["source_id"] != ids[i] {
				t.Errorf("diagnostics changed displayed item order: %v", rec)
			}
		}
	}
	reads.Store(0)
	if qualifying, err := m.Qualifying(context.Background(), f.at(8)); err != nil || len(qualifying) != 8 || reads.Load() != 33 {
		t.Errorf("CLI invocation cache/read bounds: cases=%d reads=%d err=%v", len(qualifying), reads.Load(), err)
	}
	reads.Store(0)
	if got := f.check(m, 8); len(got) != 3 || reads.Load() != 13 {
		t.Errorf("suppressed cases must not read payloads: logs=%d reads=%d", len(got), reads.Load())
	}
	// No shared sources: five emitted cases require exactly 25 reads, while
	// later cases remain unread. This exercises the absolute monitor bound.
	g := newUnbriefedFixture(t)
	for i := 0; i < 7; i++ {
		cve := fmt.Sprintf("CVE-2099-%d", 9200+i)
		for j := 0; j < 5; j++ {
			id, source := fmt.Sprintf("%s-%d", cve, j), fmt.Sprintf("source-%d", j)
			statusFixtureCheckpoint(t, g, id, source, cve, fmt.Sprintf("item: {sourceid: %s, source: %s}\nreviewhold: true\n", id, source), time.Time{})
		}
	}
	gdb := statusFixtureSQL(t, g.path)
	statusExec(t, gdb, `ALTER TABLE processing_checkpoints RENAME TO saved_checkpoints`)
	statusExec(t, gdb, `CREATE VIEW processing_checkpoints AS SELECT source_id,input_key,`+name+`(payload) AS payload,retry_at FROM saved_checkpoints`)
	reads.Store(0)
	if got := g.check(g.monitor(), 7); len(got) != 5 || reads.Load() != 25 {
		t.Errorf("absolute monitor diagnostic bound: logs=%d reads=%d", len(got), reads.Load())
	}
}
