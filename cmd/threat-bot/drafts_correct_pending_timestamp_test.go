package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// Native CLI incident contract recorded before implementation in
// .Codex/incident-20261229-pending-timestamp-precision/plan.md. These cases
// catch accepting more than writer precision loss, erasing raw history, or
// weakening the selected-row snapshot fence. No timestamp helper is called.
func TestCorrectPendingCLIWriterTimestampPrecision(t *testing.T) {
	const seconds = "2026-12-17T00:01:00Z"
	const nanos = "2026-12-17T00:01:00.211964619Z"
	const yamlHistory = `lastmod: %q
updates:
  - at: "2026-12-17T00:00:00Z"
    level: L1
    summary: Prior advisory
    sources: [fixture]
    source_urls: ["https://vendor.example/prior"]
  - at: %q
    level: L3
    summary: Reviewed fix
    sources: [fixture]
    source_urls: ["https://vendor.example/fix"]
`
	const prior = `{"at":"2026-12-17T00:00:00Z","level":"L1","summary":"Prior advisory","sources":["fixture"],"source_urls":["https://vendor.example/prior"]}`
	const update = `{"at":%q,"level":"L3","summary":"Reviewed fix","sources":["fixture"],"source_urls":["https://vendor.example/fix"]}`
	cases := []struct {
		name, yamlLastmod, yamlUpdate, sqlLastmod, sqlUpdate string
		mutate                                               string
		wantError                                            string
	}{
		{name: "writer seconds", yamlLastmod: seconds, yamlUpdate: seconds},
		{name: "lastmod seconds only", yamlLastmod: seconds},
		{name: "update seconds only", yamlUpdate: seconds},
		{name: "exact fractional"},
		{name: "exact seconds", yamlLastmod: seconds, yamlUpdate: seconds, sqlLastmod: seconds, sqlUpdate: seconds},
		{name: "lastmod explicit zero fraction", yamlLastmod: "2026-12-17T00:01:00.000Z", wantError: "lastmod metadata disagrees"},
		{name: "update explicit zero fraction", yamlUpdate: "2026-12-17T00:01:00.000Z", wantError: "update metadata disagrees"},
		{name: "lastmod explicit comma zero fraction", yamlLastmod: "2026-12-17T00:01:00,000Z", wantError: "lastmod metadata disagrees"},
		{name: "update explicit comma zero fraction", yamlUpdate: "2026-12-17T00:01:00,000Z", wantError: "update metadata disagrees"},
		{name: "exact explicit zero fraction", yamlLastmod: "2026-12-17T00:01:00.000Z", yamlUpdate: "2026-12-17T00:01:00.000Z", sqlLastmod: seconds, sqlUpdate: seconds},
		{name: "exact explicit comma zero fraction", yamlLastmod: "2026-12-17T00:01:00,000Z", yamlUpdate: "2026-12-17T00:01:00,000Z", sqlLastmod: seconds, sqlUpdate: seconds},
		{name: "lastmod next second", yamlLastmod: seconds, sqlLastmod: "2026-12-17T00:01:01.211964619Z", wantError: "lastmod metadata disagrees"},
		{name: "lastmod prior second", yamlLastmod: seconds, sqlLastmod: "2026-12-17T00:00:59.211964619Z", wantError: "lastmod metadata disagrees"},
		{name: "lastmod fractional mismatch", yamlLastmod: "2026-12-17T00:01:00.211964618Z", wantError: "lastmod metadata disagrees"},
		{name: "update fractional mismatch", yamlUpdate: "2026-12-17T00:01:00.211964618Z", wantError: "update metadata disagrees"},
		{name: "update next second", yamlUpdate: seconds, sqlUpdate: "2026-12-17T00:01:01.211964619Z", wantError: "update metadata disagrees"},
		{name: "update prior second", yamlUpdate: seconds, sqlUpdate: "2026-12-17T00:00:59.211964619Z", wantError: "update metadata disagrees"},
		{name: "malformed lastmod", yamlLastmod: "not-a-time", wantError: "lastmod metadata disagrees"},
		{name: "malformed update", yamlUpdate: "not-a-time", wantError: "update metadata disagrees"},
		{name: "NULL SQL lastmod", mutate: "sql-null", wantError: "lastmod metadata disagrees"},
		{name: "missing YAML lastmod", mutate: "yaml-missing", wantError: "lastmod metadata disagrees"},
		{name: "history count", mutate: "count", wantError: "update metadata disagrees"},
		{name: "history order", mutate: "order", wantError: "update metadata disagrees"},
		{name: "history level", mutate: "level", wantError: "update metadata disagrees"},
		{name: "history summary", mutate: "summary", wantError: "update metadata disagrees"},
		{name: "history source", mutate: "source", wantError: "update metadata disagrees"},
		{name: "history URL", mutate: "url", wantError: "update metadata disagrees"},
		{name: "proposed raw history", mutate: "proposed", wantError: "must preserve updates"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPendingFixture(t)
			yLast, yUpdate, sLast, sUpdate := tc.yamlLastmod, tc.yamlUpdate, tc.sqlLastmod, tc.sqlUpdate
			if yLast == "" {
				yLast = nanos
			}
			if yUpdate == "" {
				yUpdate = nanos
			}
			if sLast == "" {
				sLast = nanos
			}
			if sUpdate == "" {
				sUpdate = nanos
			}
			current := pendingCorrectionYAML + fmt.Sprintf(yamlHistory, yLast, yUpdate)
			next := fmt.Sprintf(update, sUpdate)
			log := "[" + prior + "," + next + "]"
			count := 2
			var sqlLast any = sLast
			switch tc.mutate {
			case "sql-null":
				sqlLast = nil
			case "yaml-missing":
				current = strings.Replace(current, fmt.Sprintf("lastmod: %q\n", yLast), "", 1)
			case "count":
				count = 1
			case "order":
				log = "[" + next + "," + prior + "]"
			case "level":
				log = strings.Replace(log, `"level":"L3"`, `"level":"L2"`, 1)
			case "summary":
				log = strings.Replace(log, "Reviewed fix", "Different summary", 1)
			case "source":
				log = strings.Replace(log, `"sources":["fixture"]`, `"sources":["different"]`, 1)
			case "url":
				log = strings.Replace(log, "https://vendor.example/fix", "https://vendor.example/other", 1)
			}
			if _, err := f.raw.Exec(`UPDATE drafts SET brief_yaml=?,lastmod=?,update_count=?,update_log=? WHERE id='selected'`, current, sqlLast, count, log); err != nil {
				t.Fatal(err)
			}
			proposed := strings.Replace(current, "severity: high", "severity: critical", 1)
			if tc.mutate == "proposed" {
				proposed = strings.Replace(proposed, "Reviewed fix", "Different summary", 1)
			}
			f.write(t, proposed)
			before := f.tables(t)
			output, err := pendingCLI(f.config, "drafts", "correct-pending", "--id", "selected", "--file", f.file)
			if !reflect.DeepEqual(before, f.tables(t)) {
				t.Fatal("preview/refusal mutated SQL state")
			}
			if tc.wantError != "" {
				if err == nil || !strings.Contains(string(output), tc.wantError) {
					t.Fatalf("expected %q refusal: %v\n%s", tc.wantError, err, output)
				}
				return
			}
			if err != nil {
				t.Fatalf("writer-compatible history refused: %v\n%s", err, output)
			}
			var preview map[string]any
			if err = json.Unmarshal(output, &preview); err != nil {
				t.Fatal(err)
			}
			otherTables := f.tables(t, "drafts", "draft_editorial_corrections")
			if output, err = pendingCLI(f.config, f.applyArgs(preview)...); err != nil {
				t.Fatalf("reviewed correction: %v\n%s", err, output)
			}
			got, err := f.db.GetDraft("selected")
			if err != nil {
				t.Fatal(err)
			}
			if got.BriefYAML != proposed || got.UpdateLog != log || got.UpdateCount != count || got.SourceIDs != `["fixture:notice"]` {
				t.Fatal("correction changed exact YAML or SQL history/source metadata")
			}
			var gotLastmod string
			if err = f.raw.QueryRow(`SELECT lastmod FROM drafts WHERE id='selected'`).Scan(&gotLastmod); err != nil {
				t.Fatal(err)
			}
			if gotLastmod != sLast {
				t.Fatalf("SQL timestamp was rewritten: %q", gotLastmod)
			}
			if !reflect.DeepEqual(otherTables, f.tables(t, "drafts", "draft_editorial_corrections")) {
				t.Fatal("correction changed unrelated state")
			}
		})
	}
}

func TestCorrectPendingCLIWriterPrecisionStillRequiresExactSnapshot(t *testing.T) {
	f := newPendingFixture(t)
	const nanos = "2026-12-17T00:00:00.211964619Z"
	current := pendingCorrectionYAML + "lastmod: \"2026-12-17T00:00:00Z\"\n"
	if _, err := f.raw.Exec(`UPDATE drafts SET brief_yaml=?,lastmod=? WHERE id='selected'`, current, nanos); err != nil {
		t.Fatal(err)
	}
	f.write(t, strings.Replace(current, "severity: high", "severity: critical", 1))
	p := f.preview(t)
	// The changed SQL time still renders as the same YAML second. Preview
	// compatibility must not make it the same authoritative selected row.
	f.exec(t, `UPDATE drafts SET lastmod='2026-12-17T00:00:00.211964620Z' WHERE id='selected'`)
	before := f.tables(t)
	output, err := pendingCLI(f.config, f.applyArgs(p)...)
	if err == nil || !strings.Contains(string(output), "selected row snapshot changed") {
		t.Fatalf("changed exact snapshot accepted: %v\n%s", err, output)
	}
	if !reflect.DeepEqual(before, f.tables(t)) {
		t.Fatal("snapshot refusal mutated SQL state")
	}
}
