package main

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// Native operator visibility must describe the durable stop/backoff without
// changing canonical YAML framing, old no-intent output, or any database row.
// A retained provider error/body is deliberately not operator header data.
func TestHeldCorrectionDraftsShowMetadata(t *testing.T) {
	for _, state := range []string{"legacy", "review", "exhausted", "retry"} {
		t.Run(state, func(t *testing.T) {
			f := newPendingFixture(t)
			if state != "legacy" {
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
			const legacyHeader = "Draft: selected\nStatus: pending\nScore: 4.5\nSource: fixture\nCreated: 2026-12-16 08:00:00\nValidation Notes: [\"terminal review hold\"]\n"
			if state == "legacy" {
				if want := legacyHeader + "\n--- Brief YAML ---\n" + pendingCorrectionYAML + "\n"; string(output) != want {
					t.Fatalf("legacy output changed: %q", output)
				}
			} else {
				for _, want := range []string{fmt.Sprintf("Held Correction: %s (attempts 2/2)", state), "Evidence Key: " + strings.Repeat("b", 64), "Correction Retry: 2026-12-29T00:00:00Z", "Correction Reason:"} {
					if !strings.Contains(string(output), want) {
						t.Fatalf("durable correction hidden (%s): %s", want, output)
					}
				}
				if strings.Contains(string(output), "RAW_PROVIDER_BODY") {
					t.Fatal("provider body exposed")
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
