package main

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Native operator visibility must describe the durable stop/backoff without
// changing canonical YAML framing, old no-intent output, or any database row.
// A retained provider error/body is deliberately not operator header data.
func TestHeldCorrectionDraftsShowMetadata(t *testing.T) {
	for _, state := range []string{"legacy", "review", "exhausted", "retry", "lifecycle"} {
		t.Run(state, func(t *testing.T) {
			f := newPendingFixture(t)
			if state == "lifecycle" {
				at := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
				if _, err := f.raw.Exec(`UPDATE drafts SET lastmod=?,update_count=3,reviewed_at=?,last_l3_dispatch=?,source_ids='["fixture:a","fixture:b"]' WHERE id='selected'`, at, at, at); err != nil {
					t.Fatal(err)
				}
			}
			if state != "legacy" && state != "lifecycle" {
				_, err := f.raw.Exec(`INSERT INTO held_corrections(id,draft_id,brief_id,snapshot_sha256,evidence_sha256,source_id,subjects,payload,state,attempts,retry_ms,history,created_ms,updated_ms) VALUES('correction','selected','brief-pending-widget',?,?,'fixture:notice','["CVE-2026-1111"]','{}',?,2,1798502400000,'[{"reason":"RAW_PROVIDER_BODY must stay private"}]',1,1)`, strings.Repeat("a", 64), strings.Repeat("b", 64), state)
				if err != nil {
					t.Fatal(err)
				}
			}
			before := f.tables(t)
			output, err := pendingCLI(f.config, "drafts", "show", "selected")
			if err != nil {
				t.Fatalf("show: %v %s", err, output)
			}
			const legacyHeader = "Draft: selected\nStatus: pending\nScore: 4.5\nSource: fixture\nCreated: 2026-12-16 08:00:00\nValidation Notes: [\"terminal review hold\"]\nDraft Lifecycle: LastmodPresent=false UpdateCount=0 ReviewedAtPresent=false LastL3DispatchPresent=false\nSource Identity: SourceIDsValid=true SourceIDCount=1\n"
			if state == "legacy" {
				if want := legacyHeader + "\n--- Brief YAML ---\n" + pendingCorrectionYAML + "\n"; string(output) != want {
					t.Fatalf("legacy output changed: %q", output)
				}
			} else if state != "lifecycle" {
				for _, want := range []string{fmt.Sprintf("Held Correction: %s (attempts 2/2)", state), "Evidence Key: " + strings.Repeat("b", 64), "Correction Retry: 2026-12-29T00:00:00Z", "Correction Reason:"} {
					if !strings.Contains(string(output), want) {
						t.Fatalf("durable correction hidden (%s): %s", want, output)
					}
				}
				if strings.Contains(string(output), "RAW_PROVIDER_BODY") {
					t.Fatal("provider body exposed")
				}
			}
			if state == "lifecycle" {
				for _, want := range []string{"Draft Lifecycle: LastmodPresent=true UpdateCount=3 ReviewedAtPresent=true LastL3DispatchPresent=true", "Source Identity: SourceIDsValid=true SourceIDCount=2"} {
					if !strings.Contains(string(output), want) {
						t.Fatalf("typed lifecycle hidden: %s", want)
					}
				}
			}
			parts := strings.SplitN(string(output), "\n--- Brief YAML ---\n", 2)
			if len(parts) != 2 || parts[1] != pendingCorrectionYAML+"\n" {
				t.Fatal("canonical YAML framing changed")
			}
			if !reflect.DeepEqual(before, f.tables(t)) {
				t.Fatal("read-only show changed durable rows")
			}
		})
	}
}
