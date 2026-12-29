package pipeline

// Precode native failure contract: an approved SQL snapshot or another approved
// CVE listing must not suppress a manual acceptance obligation. Invalid mode3
// remains visible, and the existing durable re-alert clock bounds repetitions.
import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

func TestManualPublicationOutstandingNativeMonitor(t *testing.T) {
	for _, invalid := range []bool{false, true} {
		t.Run(map[bool]string{false: "valid_approved_obligation", true: "malformed_mode3"}[invalid], func(t *testing.T) {
			f := newUnbriefedFixture(t)
			raw := "---\nid: selected-brief\ncves: [CVE-2026-123456]\n---\nprivate candidate"
			if e := f.db.CreateDraft(&storage.Draft{ID: "selected", Status: storage.StatusPending, BriefYAML: raw, SourceIDs: `["native-source"]`, CreatedAt: f.at(0)}); e != nil {
				t.Fatal(e)
			}
			if invalid {
				conn, e := sql.Open("sqlite", f.path)
				if e != nil {
					t.Fatal(e)
				}
				_, e = conn.Exec(`INSERT INTO publication_intents(draft_id,brief_yaml,claim_key,complete_draft,created_at) VALUES('selected','PRIVATE-MALFORMED','',3,?)`, f.at(0).UTC().Format(time.RFC3339Nano))
				_ = conn.Close()
				if e != nil {
					t.Fatal(e)
				}
				if e = f.db.UpdateDraftStatus("selected", storage.StatusApproved, ""); e != nil {
					t.Fatal(e)
				}
			} else {
				_, draft, source, e := f.db.ManualPublicationSnapshot("selected")
				if e != nil {
					t.Fatal(e)
				}
				at := time.Now().UTC()
				core := storage.ManualPublicationCore{DraftID: "selected", CandidateYAML: raw, CandidateSHA256: storage.ManualHash([]byte(raw)), Identity: storage.ManualIdentity{ID: "selected-brief", EventID: "selected-event", Slug: "selected-slug", PublishedAt: at.Format(time.RFC3339Nano), Subjects: []string{"CVE-2026-123456"}}, Preparation: storage.ManualPreparation{Contract: "manual-editorial-preparation-v1", At: at, PreparedSHA256: strings.Repeat("a", 64), MarkdownPath: "briefs/selected.md", MarkdownSHA256: strings.Repeat("b", 64)}, Fingerprint: strings.Repeat("c", 64), Baseline: storage.ManualGitBaseline{Commit: strings.Repeat("d", 40), Tree: strings.Repeat("e", 40), SelectedSHA256: strings.Repeat("f", 64)}}
				if _, e = f.db.AdmitManualPublication(core, draft, source, false); e != nil {
					t.Fatal(e)
				}
			}
			if e := f.db.CreateDraft(&storage.Draft{ID: "other-approved", Status: storage.StatusApproved, BriefYAML: raw, SourceIDs: `["other"]`, CreatedAt: f.at(0)}); e != nil {
				t.Fatal(e)
			}
			m := f.monitor()
			cases, e := m.Qualifying(context.Background(), f.at(1))
			if e != nil || len(cases) != 0 {
				t.Fatal("editorial qualifying meaning changed", e)
			}
			lines := f.check(m, 1)
			if len(lines) != 1 || lines[0]["error_class"] != "manual_publication_outstanding" {
				t.Fatalf("approved snapshots silenced outstanding acceptance: %v", lines)
			}
			if strings.Contains(f.log.String(), "PRIVATE-") || strings.Contains(f.log.String(), "private candidate") {
				t.Fatal("private payload emitted")
			}
			if len(f.check(m, 2)) != 0 {
				t.Fatal("manual alert ignored durable re-alert clock")
			}
			if len(f.check(f.monitor(), 25)) != 1 {
				t.Fatal("manual obligation disappeared across monitor restart")
			}
		})
	}
}
