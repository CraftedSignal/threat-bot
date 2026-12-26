package pipeline

import (
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

// A correction to the shared contract must reach existing SQLite-held drafts,
// not just fresh generation. The unchanged pending payload must become eligible
// through the normal editorial-release path without another model call.
func TestDescriptiveMitigationReleasesExistingEditorialHold(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	const guidance = "content: |\n  ## Overview\n  WidgetServer allows remote code execution.\n\n  ## Recommendation\n  For affected deployments, disabling the SQL expression feature prevents the issue.\n"
	brief := recoveryBase + "cves: [CVE-2026-8001]\n" + guidance
	now := time.Now().UTC()
	draft := &storage.Draft{ID: "descriptive-mitigation", Status: storage.StatusPending, Source: "fixture", SourceIDs: `["fixture:mitigation"]`, BriefYAML: brief, CreatedAt: now.Add(-time.Hour), ValidationNotes: `["editorial review: CVE brief requires a substantive recommendation"]`}
	if err := db.CreateDraft(draft); err != nil {
		t.Fatal(err)
	}
	p := New(Config{DB: db, Publisher: &gatedPublisher{}, AutoPublish: true, Logger: quietLogger()})
	if err := p.releaseClearedEditorialHolds(now); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetDraft(draft.ID)
	if err != nil || got == nil {
		t.Fatalf("reading draft: %v", err)
	}
	if got.BriefYAML != brief || strings.Contains(got.ValidationNotes, storage.EditorialHoldNotePrefix) || !strings.Contains(got.ValidationNotes, storage.EditorialHoldClearedPrefix) {
		t.Fatalf("unchanged mitigated draft was not released: %s; current findings: %v", got.ValidationNotes, p.editorialIssues(brief))
	}
}
