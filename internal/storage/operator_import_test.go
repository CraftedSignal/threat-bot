package storage

import (
	"path/filepath"
	"testing"
	"time"
)

func TestImportOperatorDraftStoresDraftAndIndexAtomically(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	draft := &Draft{ID: "d1", Status: StatusPending, Score: 5, Source: "operator", SourceIDs: `["operator:b"]`, BriefYAML: "id: b\n", ValidationNotes: `["n"]`, CreatedAt: now}
	entry := func(cve, draftID string) ContentIndexEntry {
		return ContentIndexEntry{CVEID: cve, TitleHash: "h", DraftID: draftID, SourceID: "operator:b", Source: "operator", CVEContext: "{}", CreatedAt: now}
	}
	// A bad second row must roll back the draft and the first row.
	if err := db.ImportOperatorDraft(draft, []ContentIndexEntry{entry("CVE-2026-1", "d1"), entry("CVE-2026-2", "other")}); err == nil {
		t.Fatal("expected error for index row of another draft")
	}
	if _, err := db.GetDraft("d1"); err == nil {
		t.Fatal("draft survived rollback")
	}
	if got, _ := db.FindByCVE("CVE-2026-1"); len(got) != 0 {
		t.Fatalf("index row survived rollback: %+v", got)
	}
	if err := db.ImportOperatorDraft(draft, []ContentIndexEntry{entry("CVE-2026-1", "d1"), entry("CVE-2026-2", "d1")}); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetDraft("d1")
	if err != nil || got.Status != StatusPending || got.Score != 5 || got.ReviewedAt != nil || got.ValidationNotes != `["n"]` || got.SourceIDs != `["operator:b"]` {
		t.Fatalf("draft = %+v, %v", got, err)
	}
	for _, cve := range []string{"CVE-2026-1", "CVE-2026-2"} {
		if rows, _ := db.FindByCVE(cve); len(rows) != 1 || rows[0].DraftID != "d1" {
			t.Fatalf("index %s = %+v", cve, rows)
		}
	}
}

func TestDraftStatusDistinguishesMissingFromError(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateDraft(&Draft{ID: "d1", Status: StatusRejected, Source: "s", BriefYAML: "id: b\n", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if status, found, err := db.DraftStatus("d1"); err != nil || !found || status != StatusRejected {
		t.Fatalf("got %q %v %v", status, found, err)
	}
	if _, found, err := db.DraftStatus("nope"); err != nil || found {
		t.Fatalf("missing draft: found=%v err=%v", found, err)
	}
}
