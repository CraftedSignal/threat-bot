package storage

// Incident regressions written before implementation: migration/data safety,
// immutable multi-revision retention, and audit-before-close storage guards.
import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sourceReviewSQLFixture(t *testing.T, d *DB, revision string) string {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{"version": 1, "kind": "grounding_contract", "source_id": "fixture:same", "source": "fixture", "revision": revision, "input_key": "input", "attempt_id": "attempt", "reason": "unknown", "subcode": "unknown", "candidate": "item: {sourceid: 'fixture:same', source: fixture, revision: " + revision + "}\nbriefyaml: PRIVATE_RETAINED_CANDIDATE\n"})
	id := fmt.Sprintf("%x", sha256.Sum256(payload))
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := d.db.Exec(`INSERT INTO source_reviews(id,source_id,source,revision,input_key,attempt_id,payload,payload_sha256,kind,disposition,observed_at,created_at,resolved_at) VALUES(?,?,?,?,?,?,?,?,?,'open_technical',?,?, '')`, id, "fixture:same", "fixture", revision, "input", "attempt", string(payload), id, "grounding_contract", now, now); err != nil {
		t.Fatalf("durable review schema/insert: %v", err)
	}
	return id
}

func TestSourceReviewMigrationPreservesExistingTables(t *testing.T) {
	path := filepath.Join(t.TempDir(), "review.db")
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('source_reviews','source_review_decisions')`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("required two durable review tables absent: count=%d err=%v", n, err)
	}
	if err := d.MarkSeenRevision("fixture:kept", "fixture", "retained observation", "r0"); err != nil {
		t.Fatal(err)
	}
	rows, err := d.db.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT IN ('sqlite_sequence','source_reviews','source_review_decisions') ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		names = append(names, s)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, name := range names {
		if err := d.db.QueryRow(`SELECT COUNT(*) FROM "` + name + `"`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		counts[name] = n
	}
	if _, err := d.db.Exec(`DROP TABLE source_review_decisions; DROP TABLE source_reviews`); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		d, err = Open(path)
		if err != nil {
			t.Fatal(err)
		}
		for name, want := range counts {
			if err := d.db.QueryRow(`SELECT COUNT(*) FROM "` + name + `"`).Scan(&n); err != nil || n != want {
				t.Fatalf("migration changed %s: %d want%d %v", name, n, want, err)
			}
		}
		var integrity string
		if err := d.db.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
			t.Fatal(integrity, err)
		}
		r, e := d.db.Query(`PRAGMA foreign_key_check`)
		if e != nil {
			t.Fatal(e)
		}
		if r.Next() {
			t.Fatal("foreign key violation")
		}
		_ = r.Close()
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSourceReviewsRetainEveryAssessmentAndGuardDecisions(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "review.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	first := sourceReviewSQLFixture(t, d, "r1")
	second := sourceReviewSQLFixture(t, d, "r2")
	if _, err := d.EnsureMergeReviewHold(MergeReviewHold{SourceID: "fixture:same", Source: "fixture", Title: "new editorial", RawOutput: "new candidate", Reason: "editorial", InputKey: "next", AttemptID: "next"}); err != nil {
		t.Fatal(err)
	}
	if err := d.QueueReplay("fixture", "fixture:same", `{"SourceID":"fixture:same"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.db.Exec(`UPDATE quarantined_items SET stored_at='2000-01-01'`); err != nil {
		t.Fatal(err)
	}
	if err := d.QuarantinePipelineItem("fixture:other", "fixture", "other", "x", "held"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{first, second} {
		var raw string
		if err := d.db.QueryRow(`SELECT payload FROM source_reviews WHERE id=?`, id).Scan(&raw); err != nil || !strings.Contains(raw, "PRIVATE_RETAINED_CANDIDATE") {
			t.Fatal("review erased by revised editorial/replay/cleanup", err)
		}
	}
	for _, q := range []string{`UPDATE source_reviews SET payload='changed' WHERE id=?`, `DELETE FROM source_reviews WHERE id=?`, `UPDATE source_reviews SET disposition='operator_closed',resolved_at='now' WHERE id=?`} {
		if _, err := d.db.Exec(q, first); err == nil {
			t.Fatalf("unprotected immutable review/decision-before-close: %s", q)
		}
	}
	if _, err := d.db.Exec(`INSERT INTO source_review_decisions(review_id,decision,operator,reason,original_sha256,receipt_sha256,receipt_path,created_at) VALUES(?,'source_not_actionable','fixture','human assessment',?,?, '/private/fixture','2026-12-28T10:00:00Z')`, first, first, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.db.Exec(`UPDATE source_reviews SET disposition='operator_closed',resolved_at='2026-12-28T10:00:00Z' WHERE id=?`, first); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DELETE FROM source_review_decisions`, `UPDATE source_review_decisions SET reason='changed'`, `UPDATE source_reviews SET disposition='open_technical' WHERE id=?`} {
		args := []any{}
		if strings.Contains(q, "?") {
			args = append(args, first)
		}
		if _, err := d.db.Exec(q, args...); err == nil {
			t.Fatalf("audit/reopen guard missing: %s", q)
		}
	}
	var disposition string
	if err := d.db.QueryRow(`SELECT disposition FROM source_reviews WHERE id=?`, second).Scan(&disposition); err != nil || disposition != "open_technical" {
		t.Fatal("resolving first assessment affected second", err)
	}
}

func TestSourceReviewSchemaRejectsUnknownProtocolAndOversize(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "bounds.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, name := range []string{"unknown disposition", "unknown kind", "unknown version", "oversize"} {
		body := map[string]any{"version": 1, "kind": "grounding_contract", "source_id": "fixture:" + name, "source": "fixture", "revision": "r1", "input_key": "input", "attempt_id": "attempt", "reason": "unknown", "subcode": "unknown", "candidate": "item: {sourceid: fixture, source: fixture}\n"}
		kind, disposition := "grounding_contract", "open_technical"
		switch name {
		case "unknown disposition":
			disposition = "future_disposition"
		case "unknown kind":
			kind = "future_kind"
			body["kind"] = kind
		case "unknown version":
			body["version"] = 2
		case "oversize":
			body["candidate"] = strings.Repeat("x", 2097153)
		}
		payload, _ := json.Marshal(body)
		id := fmt.Sprintf("%x", sha256.Sum256(payload))
		now := time.Now().UTC().Format(time.RFC3339Nano)
		if _, err := d.db.Exec(`INSERT INTO source_reviews(id,source_id,source,revision,input_key,attempt_id,payload,payload_sha256,kind,disposition,observed_at,created_at,resolved_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?, '')`, id, "fixture:"+name, "fixture", "r1", "input", "attempt", string(payload), id, kind, disposition, now, now); err == nil {
			t.Fatalf("accepted %s", name)
		}
	}
}
