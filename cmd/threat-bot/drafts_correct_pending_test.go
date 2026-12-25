package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

// Failure modes and independent expected outcomes were recorded before code in
// .Codex/incident-20261221/pending-correction-plan.md. These checks drive main in
// a separate process and inspect the resulting SQLite state, not only exit code.
const pendingCorrectionYAML = `id: brief-pending-widget
slug: 2026-12-widget-notice
event_id: widget-notice
source: fixture
title: WidgetServer advisory (CVE-2026-1111)
summary: CVE-2026-1111 affects WidgetServer installations.
severity: high
published_at: "2026-12-16T08:00:00Z"
content: |
  CVE-2026-1111 affects WidgetServer installations.

  ## Recommendation
  Upgrade WidgetServer to 4.2.1, which fixes CVE-2026-1111, and restrict the management port to administrator networks until it is patched.
references:
  - https://vendor.example/advisories/cve-2026-1111
tags: [widgetserver]
affected_vendors: [Acme]
affected_products: ["WidgetServer (>= 4.0.0, < 4.2.1)"]
cves:
  - id: CVE-2026-1111
    cvss: 9.8
    kev: false
    kev_status: "false"
`

type pendingFixture struct {
	config, dbPath, file, backup string
	raw                          *sql.DB
	db                           *storage.DB
}

func pendingCLI(config string, args ...string) ([]byte, error) {
	if binary := os.Getenv("THREAT_BOT_PENDING_CORRECTION_CLI"); binary != "" {
		cmd := exec.Command(binary, append([]string{"-config", config}, args...)...)
		cmd.Env = append(os.Environ(), "GITHUB_TOKEN=", "THREAT_BOT_CONFIG=")
		return cmd.CombinedOutput()
	}
	return fixtureCLI(config, args...)
}

func newPendingFixture(t *testing.T) *pendingFixture {
	t.Helper()
	dir := t.TempDir()
	f := &pendingFixture{config: filepath.Join(dir, "config.yaml"), dbPath: filepath.Join(dir, "drafts.db"), file: filepath.Join(dir, "reviewed.yaml"), backup: filepath.Join(dir, "backups")}
	// Unusable publishing credentials prove this command does not construct a
	// publisher. No LLM/provider configuration is supplied.
	config := fmt.Sprintf("db:\n  path: %q\ngithub:\n  app_id: 1\n  installation_id: 2\n  private_key_path: %q\npublish: {repo_slug: owner/feed, feed_public_key: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', site_url: 'https://example.org'}\n", f.dbPath, filepath.Join(dir, "missing-private-key"))
	if err := os.WriteFile(f.config, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	var err error
	f.db, err = storage.Open(f.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	f.raw, err = sql.Open("sqlite", f.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.raw.Close(); _ = f.db.Close() })
	for _, id := range []string{"selected", "unrelated"} {
		if err := f.db.CreateDraft(&storage.Draft{ID: id, Status: storage.StatusPending, Score: 4.5, Source: "fixture", SourceIDs: `["fixture:notice"]`, BriefYAML: pendingCorrectionYAML, ValidationNotes: `["terminal review hold"]`, CreatedAt: time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, statement := range []string{
		`UPDATE drafts SET correlation='cached' WHERE id='selected'`,
		`INSERT INTO content_index(cve_id,draft_id,source_id,source,created_at) VALUES('CVE-2026-1111','selected','fixture:notice','fixture','2026-12-16')`,
		`INSERT INTO processing_checkpoints VALUES('fixture:notice','input','{"ReviewHold":"terminal"}','2026-12-16')`,
		`INSERT INTO pipeline_quarantine(source_id,source,title,raw_output,error_message,created_at) VALUES('fixture:notice','fixture','notice','synthetic','terminal hold','2026-12-16')`,
		`INSERT INTO seen_items VALUES('fixture:old','fixture','old notice','2026-12-16')`,
		`INSERT INTO publication_intents(draft_id,brief_yaml,created_at) VALUES('unrelated','unrelated','2026-12-16')`,
		`INSERT INTO publish_outbox(brief_id,kind,brief_yaml,seq,enqueued_at) VALUES('unrelated','brief','unrelated',1,'2026-12-16')`,
		`INSERT INTO publication_attempts(id,namespace,fingerprint,render_time,state,frozen_rows) VALUES('terminal','feed','fixture','2026-12-16','complete','[]')`,
	} {
		f.exec(t, statement)
	}
	f.write(t, strings.Replace(pendingCorrectionYAML, "severity: high", "severity: critical", 1))
	return f
}

func (f *pendingFixture) exec(t *testing.T, query string) {
	t.Helper()
	if _, err := f.raw.Exec(query); err != nil {
		t.Fatal(err)
	}
}

func (f *pendingFixture) write(t *testing.T, value string) {
	t.Helper()
	if err := os.WriteFile(f.file, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func (f *pendingFixture) preview(t *testing.T) map[string]any {
	t.Helper()
	output, err := pendingCLI(f.config, "drafts", "correct-pending", "--id", "selected", "--file", f.file)
	if err != nil {
		t.Fatalf("preview: %v\n%s", err, output)
	}
	var result map[string]any
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("preview JSON: %v\n%s", err, output)
	}
	return result
}

func (f *pendingFixture) applyArgs(p map[string]any) []string {
	return []string{"drafts", "correct-pending", "--id", "selected", "--file", f.file, "--apply", "--expect-sha256", p["current_sha256"].(string), "--expect-proposed-sha256", p["proposed_sha256"].(string), "--expect-snapshot-sha256", p["snapshot_sha256"].(string), "--backup-dir", f.backup, "--operator", "fixture-reviewer", "--reason", "Reviewed severity correction"}
}

// Every table is synthetic. Hash all contents to catch unexpected workflow,
// ownership, queue or historical mutations, including tables added later.
func (f *pendingFixture) tables(t *testing.T, exclude ...string) map[string]string {
	t.Helper()
	rows, err := f.raw.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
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
	out := map[string]string{}
	for _, name := range names {
		if containsString(exclude, name) {
			continue
		}
		r, err := f.raw.Query(`SELECT * FROM "` + name + `"`)
		if err != nil {
			t.Fatal(err)
		}
		columns, _ := r.Columns()
		var records []string
		for r.Next() {
			values := make([]any, len(columns))
			pointers := make([]any, len(columns))
			for i := range values {
				pointers[i] = &values[i]
			}
			if err := r.Scan(pointers...); err != nil {
				t.Fatal(err)
			}
			encoded, _ := json.Marshal(values)
			records = append(records, string(encoded))
		}
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		sort.Strings(records)
		encoded, _ := json.Marshal(records)
		out[name] = fmt.Sprintf("%x", sha256.Sum256(encoded))
	}
	return out
}

func containsString(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

func TestCorrectPendingCLIExactAtomicLocalCorrection(t *testing.T) {
	f := newPendingFixture(t)
	before := f.tables(t)
	p := f.preview(t)
	t.Logf("reviewed selected metadata: %#v", p)
	if p["status"] != "pending" || p["brief_id"] != "brief-pending-widget" || p["source"] != "fixture" || !reflect.DeepEqual(p["subject_cves"], []any{"CVE-2026-1111"}) {
		t.Fatalf("wrong selected identity/owner: %#v", p)
	}
	if !reflect.DeepEqual(before, f.tables(t)) {
		t.Fatal("preview mutated table contents")
	}
	selected, _ := f.db.GetDraft("selected")
	unrelated, _ := f.db.GetDraft("unrelated")
	args := f.applyArgs(p)
	output, err := pendingCLI(f.config, args...)
	if err != nil {
		t.Fatalf("apply: %v\n%s", err, output)
	}
	reviewed, _ := os.ReadFile(f.file)
	after, err := f.db.GetDraft("selected")
	if err != nil || after.BriefYAML != string(reviewed) {
		t.Fatalf("exact reviewed bytes not stored: %v", err)
	}
	after.BriefYAML = selected.BriefYAML
	if !reflect.DeepEqual(selected, after) {
		t.Fatalf("selected metadata changed: before=%+v after=%+v", selected, after)
	}
	u, _ := f.db.GetDraft("unrelated")
	if !reflect.DeepEqual(unrelated, u) {
		t.Fatal("unrelated draft changed")
	}
	otherBefore := before
	delete(otherBefore, "drafts")
	delete(otherBefore, "draft_editorial_corrections")
	if !reflect.DeepEqual(otherBefore, f.tables(t, "drafts", "draft_editorial_corrections")) {
		t.Fatal("workflow/index/queue/hold contents changed")
	}
	var status, oldYAML, newYAML, backup string
	if err := f.raw.QueryRow(`SELECT draft_status,previous_yaml,revised_yaml,backup_path FROM draft_editorial_corrections WHERE draft_id='selected'`).Scan(&status, &oldYAML, &newYAML, &backup); err != nil || status != "pending" || oldYAML != pendingCorrectionYAML || newYAML != string(reviewed) {
		t.Fatalf("audit: %s %v", status, err)
	}
	data, err := os.ReadFile(backup)
	info, statErr := os.Stat(backup)
	if err != nil || string(data) != pendingCorrectionYAML || statErr != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private exact backup: %v %v", err, statErr)
	}
	var correlation sql.NullString
	if err := f.raw.QueryRow(`SELECT correlation FROM drafts WHERE id='selected'`).Scan(&correlation); err != nil || correlation.Valid {
		t.Fatalf("derived correlation retained: %v %v", correlation, err)
	}
	for _, statement := range []string{`UPDATE draft_editorial_corrections SET reason='changed'`, `DELETE FROM draft_editorial_corrections`} {
		if _, err := f.raw.Exec(statement); err == nil {
			t.Fatal("audit is not append-only")
		}
	}
	committed := f.tables(t)
	if output, err := pendingCLI(f.config, args...); err == nil {
		t.Fatalf("replayed apply succeeded: %s", output)
	}
	if !reflect.DeepEqual(committed, f.tables(t)) {
		t.Fatal("replay changed contents or added a second audit")
	}
	t.Logf("verified exact candidate bytes, private mode-0600 original backup, pending audit, unchanged selected metadata/all other tables, cleared correlation and replay refusal")
}

func TestCorrectPendingCLIRefusesStaleReviewAndPublicationWork(t *testing.T) {
	cases := []struct{ name, mutation, want string }{
		{"yaml", `UPDATE drafts SET brief_yaml=brief_yaml||'# changed' WHERE id='selected'`, "changed"},
		{"status", `UPDATE drafts SET status='approved' WHERE id='selected'`, "pending"},
		{"owner", `UPDATE drafts SET source_ids='["other"]' WHERE id='selected'`, "snapshot"},
		{"score", `UPDATE drafts SET score=2 WHERE id='selected'`, "snapshot"},
		{"notes", `UPDATE drafts SET validation_notes='[]' WHERE id='selected'`, "snapshot"},
		{"intent", `INSERT INTO publication_intents(draft_id,brief_yaml,created_at) VALUES('selected','old','2026-12-16')`, "intent"},
		{"outbox", `INSERT INTO publish_outbox(brief_id,kind,brief_yaml,seq,enqueued_at) VALUES('brief-pending-widget','brief','old',2,'2026-12-16')`, "outbox"},
		{"completion receipt", `INSERT INTO publish_outbox(brief_id,kind,brief_yaml,seq,enqueued_at) VALUES('brief-pending-widget','brief','{"committed":true}',2,'2026-12-16')`, "outbox"},
		{"selected retirement", `INSERT INTO publish_outbox(brief_id,kind,brief_yaml,seq,enqueued_at) VALUES('retire:brief-pending-widget','retirement','{}',2,'2026-12-16')`, "outbox"},
		{"unresolved feed", `INSERT INTO publication_attempts(id,namespace,fingerprint,render_time,state,frozen_rows) VALUES('unresolved','feed','fixture','2026-12-16','unknown','[]')`, "unresolved"},
		{"audit failure", `CREATE TRIGGER fail_correction BEFORE INSERT ON draft_editorial_corrections BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`, "audit"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPendingFixture(t)
			p := f.preview(t)
			f.exec(t, tc.mutation)
			before := f.tables(t)
			if output, err := pendingCLI(f.config, f.applyArgs(p)...); err == nil || !strings.Contains(strings.ToLower(string(output)), tc.want) {
				t.Fatalf("expected %s refusal: %v\n%s", tc.want, err, output)
			}
			if !reflect.DeepEqual(before, f.tables(t)) {
				t.Fatal("refusal changed database contents")
			}
		})
	}
	t.Run("publication lock", func(t *testing.T) {
		f := newPendingFixture(t)
		p := f.preview(t)
		release, err := f.db.LockPublication()
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		before := f.tables(t)
		if output, err := pendingCLI(f.config, f.applyArgs(p)...); err == nil || !strings.Contains(string(output), "busy") {
			t.Fatalf("expected busy lock: %v\n%s", err, output)
		}
		if !reflect.DeepEqual(before, f.tables(t)) {
			t.Fatal("busy lock mutated database")
		}
	})
}

func TestCorrectPendingCLIRejectsIncompleteOrTransferredCandidate(t *testing.T) {
	cases := []struct{ name, proposed string }{
		{"identity", strings.Replace(pendingCorrectionYAML, "id: brief-pending-widget", "id: other", 1)},
		{"source", strings.Replace(pendingCorrectionYAML, "source: fixture", "source: other", 1)},
		{"subject", pendingCorrectionYAML + "  - id: CVE-2026-2222\n"},
		{"history", pendingCorrectionYAML + "revision: 2\n"},
		{"lastmod", pendingCorrectionYAML + "lastmod: 2026-12-20T00:00:00Z\n"},
		{"invalid contract", strings.Replace(pendingCorrectionYAML, "severity: high", "severity: invalid", 1)},
		{"second document", pendingCorrectionYAML + "---\nextra: ignored\n"},
		{"invalid Sigma", pendingCorrectionYAML + "rules:\n  - title: Invalid fixture rule\n    logsource: {product: linux}\n    detection: {}\n"},
		{"unchanged", pendingCorrectionYAML},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPendingFixture(t)
			f.write(t, tc.proposed)
			before := f.tables(t)
			if output, err := pendingCLI(f.config, "drafts", "correct-pending", "--id", "selected", "--file", f.file); err == nil {
				t.Fatalf("invalid preview succeeded: %s", output)
			}
			if !reflect.DeepEqual(before, f.tables(t)) {
				t.Fatal("invalid candidate changed table contents")
			}
		})
	}
}

func TestCorrectPendingCLIApplyReviewRequirements(t *testing.T) {
	for _, option := range []string{"--expect-sha256", "--expect-proposed-sha256", "--expect-snapshot-sha256", "--backup-dir", "--operator", "--reason"} {
		t.Run(option, func(t *testing.T) {
			f := newPendingFixture(t)
			p := f.preview(t)
			args := f.applyArgs(p)
			for i, arg := range args {
				if arg == option {
					args[i+1] = ""
				}
			}
			before := f.tables(t)
			if output, err := pendingCLI(f.config, args...); err == nil {
				t.Fatalf("missing review requirement accepted: %s", output)
			}
			if !reflect.DeepEqual(before, f.tables(t)) {
				t.Fatal("missing review requirement mutated database")
			}
		})
	}
}

func TestCorrectPendingCLIFalseHashesBackupFailureAndMetadataMismatch(t *testing.T) {
	for _, option := range []string{"--expect-sha256", "--expect-proposed-sha256", "--expect-snapshot-sha256", "--backup-dir", "metadata"} {
		t.Run(option, func(t *testing.T) {
			f := newPendingFixture(t)
			p := f.preview(t)
			args := f.applyArgs(p)
			if option == "metadata" {
				f.exec(t, `UPDATE drafts SET update_count=1 WHERE id='selected'`)
			} else {
				for i, arg := range args {
					if arg == option {
						args[i+1] = strings.Repeat("0", 64)
						if option == "--backup-dir" {
							args[i+1] = f.file // an existing regular file, not a directory
						}
					}
				}
			}
			before := f.tables(t)
			if output, err := pendingCLI(f.config, args...); err == nil {
				t.Fatalf("bad review/backup/metadata accepted: %s", output)
			}
			if !reflect.DeepEqual(before, f.tables(t)) {
				t.Fatal("refusal mutated table contents")
			}
		})
	}
}

func TestCorrectPendingCLINormalizedSubjectsAndExistingHistory(t *testing.T) {
	f := newPendingFixture(t)
	at := "2026-12-17T00:00:00Z"
	old := pendingCorrectionYAML + "revision: 1\nlastmod: \"" + at + "\"\nupdates:\n  - at: \"" + at + "\"\n    level: L1\n    summary: Reviewed vendor advisory\n    sources: [fixture]\n"
	log := `[{"at":"2026-12-17T00:00:00Z","level":"L1","summary":"Reviewed vendor advisory","sources":["fixture"]}]`
	if _, err := f.raw.Exec(`UPDATE drafts SET brief_yaml=?,lastmod=?,update_count=1,update_log=? WHERE id='selected'`, old, at, log); err != nil {
		t.Fatal(err)
	}
	newYAML := strings.Replace(old, "severity: high", "severity: critical", 1)
	newYAML = strings.Replace(newYAML, "  - id: CVE-2026-1111", "  - id: cve-2026-1111", 1)
	f.write(t, newYAML)
	p := f.preview(t)
	if output, err := pendingCLI(f.config, f.applyArgs(p)...); err != nil {
		t.Fatalf("normalized same subject/history refused: %v\n%s", err, output)
	}
	draft, _ := f.db.GetDraft("selected")
	if draft.BriefYAML != newYAML || draft.UpdateCount != 1 || draft.UpdateLog != log || draft.Lastmod == nil || draft.Lastmod.Format(time.RFC3339) != at {
		t.Fatalf("history or exact bytes changed: %+v", draft)
	}
}

func TestCorrectPendingCLIMigratesHistoricalApprovedAudit(t *testing.T) {
	f := newPendingFixture(t)
	// Recreate the pre-feature audit schema, preserving its old append-only
	// triggers. The next actual CLI process owns migration.
	f.exec(t, `DROP TABLE draft_editorial_corrections`)
	f.exec(t, `CREATE TABLE draft_editorial_corrections(id INTEGER PRIMARY KEY AUTOINCREMENT,draft_id TEXT NOT NULL,brief_id TEXT NOT NULL,operator TEXT NOT NULL,reason TEXT NOT NULL,previous_yaml TEXT NOT NULL,revised_yaml TEXT NOT NULL,previous_lastmod DATETIME,revised_lastmod DATETIME,previous_update_count INTEGER NOT NULL,revised_update_count INTEGER NOT NULL,previous_update_log TEXT,revised_update_log TEXT,backup_path TEXT NOT NULL,corrected_at DATETIME NOT NULL)`)
	f.exec(t, `INSERT INTO draft_editorial_corrections(draft_id,brief_id,operator,reason,previous_yaml,revised_yaml,previous_update_count,revised_update_count,backup_path,corrected_at) VALUES('historical','old-brief','old-reviewer','old-reason','before','after',0,0,'/old-backup','2026-12-16')`)
	if output, err := pendingCLI(f.config, "drafts", "list"); err != nil {
		t.Fatalf("migration command: %v\n%s", err, output)
	}
	var status, previous string
	if err := f.raw.QueryRow(`SELECT draft_status,previous_yaml FROM draft_editorial_corrections WHERE draft_id='historical'`).Scan(&status, &previous); err != nil || status != "approved" || previous != "before" {
		t.Fatalf("historical audit migration: %s %s %v", status, previous, err)
	}
	if _, err := f.raw.Exec(`DELETE FROM draft_editorial_corrections`); err == nil {
		t.Fatal("migration lost append-only protection")
	}
}
