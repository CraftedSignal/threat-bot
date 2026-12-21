package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

const importYAML = `id: brief-imp-1
slug: 2026-12-imp-example
title: WidgetServer remote code execution (CVE-2026-1111)
summary: CVE-2026-1111 lets unauthenticated attackers run code on WidgetServer.
severity: high
published_at: "2026-12-16T08:00:00Z"
content: |
  CVE-2026-1111 lets unauthenticated attackers run code on WidgetServer.

  ## Recommendation
  Upgrade WidgetServer to 4.2.1, which fixes CVE-2026-1111, and restrict the management port to administrator networks until it is patched.
references:
  - https://vendor.example/advisories/cve-2026-1111
tags: [rce, widgetserver]
affected_vendors: [Acme]
affected_products: ["WidgetServer (>= 4.0.0, < 4.2.1)"]
cves:
  - id: CVE-2026-1111
    cvss: 9.8
    kev: false
    kev_status: "false"
  - id: cve-2026-2222
  - id: CVE-2026-1111
`

func importSHA(content string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(content))) }

func openImportDB(t *testing.T) *storage.DB {
	t.Helper()
	db, err := storage.Open(filepath.Join(t.TempDir(), "drafts.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func writeImportFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "import.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func importApplyArgs(file, content string) []string {
	return []string{"--file", file, "--apply", "--expect-sha256", importSHA(content), "--operator", "alice", "--reason", "urgent zero-day"}
}

func countDrafts(t *testing.T, db *storage.DB) int {
	t.Helper()
	n := 0
	for _, status := range []string{storage.StatusPending, storage.StatusApproved, storage.StatusRejected} {
		for _, err := range db.DraftsWithStatus(status) {
			if err != nil {
				t.Fatal(err)
			}
			n++
		}
	}
	return n
}

func TestDraftsImportNeedsNoPublisher(t *testing.T) {
	for _, args := range [][]string{
		{"import", "--file", "x"},
		{"import", "--file", "x", "--apply", "--expect-sha256", "abc", "--operator", "a", "--reason", "r"},
	} {
		need, err := draftsNeedPublisher(args)
		if need || err != nil {
			t.Fatalf("draftsNeedPublisher(%v) = %v, %v", args, need, err)
		}
	}
}

func TestDraftsImportPreviewWritesNothing(t *testing.T) {
	db := openImportDB(t)
	var out bytes.Buffer
	if err := runDraftsImport(db, []string{"--file", writeImportFile(t, importYAML)}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"brief-imp-1", "2026-12-imp-example", "WidgetServer remote code execution", "2026-12-16T08:00:00Z", "CVE-2026-1111, CVE-2026-2222", "operator:brief-imp-1", importSHA(importYAML),
		"Preview only. Review the YAML, then rerun with --apply, --expect-sha256, --operator, and --reason."} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("preview lacks %q:\n%s", want, out.String())
		}
	}
	if countDrafts(t, db) != 0 {
		t.Fatal("preview stored a draft")
	}
	if entries, _ := db.FindByCVE("CVE-2026-1111"); len(entries) != 0 {
		t.Fatalf("preview indexed content: %+v", entries)
	}
}

func TestDraftsImportApplyStoresPendingDraftAndIndex(t *testing.T) {
	db := openImportDB(t)
	var out bytes.Buffer
	before := time.Now().UTC().Add(-time.Second)
	if err := runDraftsImport(db, importApplyArgs(writeImportFile(t, importYAML), importYAML), &out); err != nil {
		t.Fatal(err)
	}
	var drafts []*storage.Draft
	for d, err := range db.DraftsWithStatus(storage.StatusPending) {
		if err != nil {
			t.Fatal(err)
		}
		drafts = append(drafts, d)
	}
	if len(drafts) != 1 || countDrafts(t, db) != 1 {
		t.Fatalf("pending drafts = %d, all = %d", len(drafts), countDrafts(t, db))
	}
	d := drafts[0]
	if d.Score != 5 || d.Source != "operator" || d.SourceIDs != `["operator:brief-imp-1"]` || d.BriefYAML != importYAML ||
		d.ValidationNotes != `["operator import by alice: urgent zero-day"]` || d.CreatedAt.Before(before) || d.ReviewedAt != nil {
		t.Fatalf("unexpected draft %+v", d)
	}
	want := "Imported brief brief-imp-1 as pending draft " + d.ID + ".\nReview:  threat-bot drafts show " + d.ID + "\nPublish: threat-bot drafts approve --publish " + d.ID + "\n"
	if !strings.HasSuffix(out.String(), want) {
		t.Fatalf("output = %q", out.String())
	}
	for _, cve := range []string{"CVE-2026-1111", "CVE-2026-2222"} {
		entries, err := db.FindByCVE(cve)
		if err != nil || len(entries) != 1 || entries[0].DraftID != d.ID {
			t.Fatalf("index for %s = %+v, %v", cve, entries, err)
		}
	}
}

func TestDraftsImportApplyCustomSource(t *testing.T) {
	db := openImportDB(t)
	args := append(importApplyArgs(writeImportFile(t, importYAML), importYAML), "--source", "vendor-psirt", "--source-id", "psirt:42")
	if err := runDraftsImport(db, args, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	for d := range db.DraftsWithStatus(storage.StatusPending) {
		if d.Source != "vendor-psirt" || d.SourceIDs != `["psirt:42"]` {
			t.Fatalf("draft = %+v", d)
		}
	}
}

func TestDraftsImportApplyGuards(t *testing.T) {
	file := writeImportFile(t, importYAML)
	sha := importSHA(importYAML)
	cases := map[string][]string{
		"missing sha":    {"--file", file, "--apply", "--operator", "a", "--reason", "r"},
		"wrong sha":      {"--file", file, "--apply", "--expect-sha256", strings.Repeat("0", 64), "--operator", "a", "--reason", "r"},
		"missing op":     {"--file", file, "--apply", "--expect-sha256", sha, "--reason", "r"},
		"blank reason":   {"--file", file, "--apply", "--expect-sha256", sha, "--operator", "a", "--reason", "  "},
		"missing reason": {"--file", file, "--apply", "--expect-sha256", sha, "--operator", "a"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			db := openImportDB(t)
			if err := runDraftsImport(db, args, &bytes.Buffer{}); err == nil {
				t.Fatal("expected error")
			}
			if countDrafts(t, db) != 0 {
				t.Fatal("draft stored")
			}
		})
	}
	t.Run("uppercase sha accepted", func(t *testing.T) {
		db := openImportDB(t)
		args := []string{"--file", file, "--apply", "--expect-sha256", strings.ToUpper(sha), "--operator", "a", "--reason", "r"}
		if err := runDraftsImport(db, args, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestDraftsImportRefusesContractViolationInPreviewAndApply(t *testing.T) {
	invalid := strings.Replace(importYAML, "severity: high\n", "", 1)
	if invalid == importYAML {
		t.Fatal("fixture edit failed")
	}
	file := writeImportFile(t, invalid)
	for name, args := range map[string][]string{"preview": {"--file", file}, "apply": importApplyArgs(file, invalid)} {
		t.Run(name, func(t *testing.T) {
			db := openImportDB(t)
			err := runDraftsImport(db, args, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), "publication contract") {
				t.Fatalf("err = %v", err)
			}
			if countDrafts(t, db) != 0 {
				t.Fatal("draft stored")
			}
		})
	}
}

func TestDraftsImportRefusesEditorialReviewIssues(t *testing.T) {
	// A CVE whose year is later than published_at is an editorial issue.
	invalid := strings.Replace(importYAML, "cve-2026-2222", "CVE-2030-0001", 1)
	db := openImportDB(t)
	err := runDraftsImport(db, []string{"--file", writeImportFile(t, invalid)}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "brief requires editorial review") {
		t.Fatalf("err = %v", err)
	}
}

func seedImportDraft(t *testing.T, db *storage.DB, id, status, yaml string) {
	t.Helper()
	if err := db.CreateDraft(&storage.Draft{ID: id, Status: status, Source: "test", BriefYAML: yaml, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
}

func seedImportIndex(t *testing.T, db *storage.DB, cve, draftID string) {
	t.Helper()
	if err := db.IndexContent(&storage.ContentIndexEntry{CVEID: cve, TitleHash: "x", DraftID: draftID, SourceID: "s", Source: "s", CVEContext: "{}", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
}

func TestDraftsImportCollisions(t *testing.T) {
	file := writeImportFile(t, importYAML)
	other := func(id, slug string) string {
		return "id: " + id + "\nslug: " + slug + "\ntitle: Other\npublished_at: 2026-12-01T00:00:00Z\n"
	}
	cases := []struct {
		name, id, status, yaml string
	}{
		{"id vs pending", "d-pending", storage.StatusPending, other("brief-imp-1", "different")},
		{"id vs approved", "d-approved", storage.StatusApproved, other("brief-imp-1", "different")},
		{"id case-insensitive", "d-approved", storage.StatusApproved, other("BRIEF-IMP-1", "different")},
		{"slug vs pending", "d-pending", storage.StatusPending, other("different", "2026-12-imp-example")},
		{"slug vs approved", "d-approved", storage.StatusApproved, other("different", "2026-12-imp-example")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := openImportDB(t)
			seedImportDraft(t, db, tc.id, tc.status, tc.yaml)
			for _, args := range [][]string{{"--file", file}, importApplyArgs(file, importYAML)} {
				err := runDraftsImport(db, args, &bytes.Buffer{})
				if err == nil || !strings.Contains(err.Error(), tc.id) {
					t.Fatalf("err = %v", err)
				}
			}
			if countDrafts(t, db) != 1 {
				t.Fatal("state changed")
			}
		})
	}
	for _, status := range []string{storage.StatusPending, storage.StatusApproved} {
		t.Run("cve covered by "+status+" draft", func(t *testing.T) {
			db := openImportDB(t)
			seedImportDraft(t, db, "covering", status, other("unrelated", "unrelated")+"cves:\n  - id: CVE-2026-2222\n")
			seedImportIndex(t, db, "CVE-2026-2222", "covering")
			err := runDraftsImport(db, importApplyArgs(file, importYAML), &bytes.Buffer{})
			want := "CVE-2026-2222 is already covered by " + status + " draft covering; amend or approve that draft instead of importing"
			if err == nil || err.Error() != want {
				t.Fatalf("err = %v, want %q", err, want)
			}
			if countDrafts(t, db) != 1 {
				t.Fatal("state changed")
			}
		})
	}
	t.Run("cve indexed for rejected draft does not block", func(t *testing.T) {
		db := openImportDB(t)
		seedImportDraft(t, db, "gone", storage.StatusRejected, other("unrelated", "unrelated"))
		seedImportIndex(t, db, "CVE-2026-2222", "gone")
		if err := runDraftsImport(db, importApplyArgs(file, importYAML), &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("cve indexed for missing draft does not block", func(t *testing.T) {
		db := openImportDB(t)
		seedImportIndex(t, db, "CVE-2026-2222", "no-such-draft")
		if err := runDraftsImport(db, importApplyArgs(file, importYAML), &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("cve indexed with empty draft id does not block", func(t *testing.T) {
		db := openImportDB(t)
		seedImportIndex(t, db, "CVE-2026-2222", "")
		if err := runDraftsImport(db, importApplyArgs(file, importYAML), &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("unparseable drafts are skipped and counted", func(t *testing.T) {
		db := openImportDB(t)
		seedImportDraft(t, db, "broken", storage.StatusPending, "not: [valid")
		var out bytes.Buffer
		if err := runDraftsImport(db, []string{"--file", file}, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "Skipped 1 draft(s) with invalid brief YAML.") {
			t.Fatalf("output = %s", out.String())
		}
	})
}

func TestDraftsImportRequiresCurrentSubjectCoverage(t *testing.T) {
	for _, status := range []string{storage.StatusPending, storage.StatusApproved} {
		for _, subjects := range []string{
			"cves:\n  - id: CVE-2026-4444\n",
			"cves: [CVE-2026-22220]\n",
		} {
			t.Run(status+"/"+strings.TrimSpace(subjects), func(t *testing.T) {
				db := openImportDB(t)
				// The index and narrative mention the imported CVE, but the
				// current structured subject belongs to a neighboring brief.
				neighbor := "id: brief-neighbor\nslug: neighbor\ntitle: Neighbor\npublished_at: 2026-12-01T00:00:00Z\ncontent: Historical reference CVE-2026-2222.\n" + subjects
				seedImportDraft(t, db, "neighbor", status, neighbor)
				seedImportIndex(t, db, "CVE-2026-2222", "neighbor")
				before, err := db.FindByCVE("CVE-2026-2222")
				if err != nil {
					t.Fatal(err)
				}
				file := writeImportFile(t, importYAML)
				if err := runDraftsImport(db, []string{"--file", file}, &bytes.Buffer{}); err != nil {
					t.Fatalf("neighbor index prevented preview: %v", err)
				}
				if countDrafts(t, db) != 1 {
					t.Fatal("preview changed drafts")
				}
				if err := runDraftsImport(db, importApplyArgs(file, importYAML), &bytes.Buffer{}); err != nil {
					t.Fatalf("neighbor index prevented new pending draft: %v", err)
				}
				if countDrafts(t, db) != 2 {
					t.Fatal("expected exactly one new draft")
				}
				old, err := db.GetDraft("neighbor")
				if err != nil || old.Status != status || old.BriefYAML != neighbor {
					t.Fatalf("neighbor changed: %+v, %v", old, err)
				}
				after, err := db.FindByCVE("CVE-2026-2222")
				if err != nil || len(after) != len(before)+1 {
					t.Fatalf("index after import = %+v, %v", after, err)
				}
				var importedID string
				for _, entry := range after {
					if entry.DraftID == "neighbor" {
						if !reflect.DeepEqual(entry, before[0]) {
							t.Fatalf("existing index row changed: %+v", entry)
						}
					} else {
						importedID = entry.DraftID
					}
				}
				imported, err := db.GetDraft(importedID)
				if err != nil || imported.Status != storage.StatusPending || imported.BriefYAML != importYAML {
					t.Fatalf("new pending draft = %+v, %v", imported, err)
				}
			})
		}
	}
}

func TestDraftsImportRetainsExactSubjectCoverageGuard(t *testing.T) {
	for _, status := range []string{storage.StatusPending, storage.StatusApproved} {
		for _, subjects := range []string{"cves:\n  - id: ' cve-2026-2222 '\n", "cves: [' cve-2026-2222 ']\n"} {
			t.Run(status+"/"+strings.TrimSpace(subjects), func(t *testing.T) {
				db := openImportDB(t)
				seedImportDraft(t, db, "covering", status, "id: brief-covering\nslug: covering\n"+subjects)
				seedImportIndex(t, db, "CVE-2026-2222", "covering")
				file := writeImportFile(t, importYAML)
				for _, args := range [][]string{{"--file", file}, importApplyArgs(file, importYAML)} {
					err := runDraftsImport(db, args, &bytes.Buffer{})
					want := "CVE-2026-2222 is already covered by " + status + " draft covering; amend or approve that draft instead of importing"
					if err == nil || err.Error() != want {
						t.Fatalf("err = %v, want %q", err, want)
					}
				}
				if countDrafts(t, db) != 1 {
					t.Fatal("covered import changed drafts")
				}
			})
		}
	}
}

func TestDraftsImportFailsClosedForUnreadableLinkedCoverage(t *testing.T) {
	for _, status := range []string{storage.StatusPending, storage.StatusApproved} {
		t.Run(status, func(t *testing.T) {
			db := openImportDB(t)
			seedImportDraft(t, db, "broken", status, "not: [valid")
			seedImportIndex(t, db, "CVE-2026-2222", "broken")
			file := writeImportFile(t, importYAML)
			for _, args := range [][]string{{"--file", file}, importApplyArgs(file, importYAML)} {
				err := runDraftsImport(db, args, &bytes.Buffer{})
				if err == nil || !strings.Contains(err.Error(), "parsing indexed draft broken for CVE-2026-2222") {
					t.Fatalf("expected fail-closed coverage parse error, got %v", err)
				}
			}
			if countDrafts(t, db) != 1 {
				t.Fatal("unreadable coverage import changed drafts")
			}
		})
	}
	t.Run("lookup failure", func(t *testing.T) {
		db := openImportDB(t)
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		err := runDraftsImport(db, importApplyArgs(writeImportFile(t, importYAML), importYAML), &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "database is closed") {
			t.Fatalf("expected fail-closed lookup error, got %v", err)
		}
	})
}

func TestDraftsImportRejectsInvalidInput(t *testing.T) {
	cases := map[string]string{
		"empty":            "  \n",
		"invalid yaml":     "id: [unterminated",
		"missing id":       strings.Replace(importYAML, "id: brief-imp-1\n", "", 1),
		"blank id":         strings.Replace(importYAML, "id: brief-imp-1\n", "id: \"  \"\n", 1),
		"missing slug":     strings.Replace(importYAML, "slug: 2026-12-imp-example\n", "", 1),
		"missing title":    strings.Replace(importYAML, "title: WidgetServer remote code execution (CVE-2026-1111)\n", "", 1),
		"bad published_at": strings.Replace(importYAML, "2026-12-16T08:00:00Z", "yesterday", 1),
		"bad lastmod":      importYAML + "lastmod: soon\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			db := openImportDB(t)
			if err := runDraftsImport(db, importApplyArgs(writeImportFile(t, content), content), &bytes.Buffer{}); err == nil {
				t.Fatal("expected error")
			}
			if countDrafts(t, db) != 0 {
				t.Fatal("state changed")
			}
		})
	}
	t.Run("valid with lastmod", func(t *testing.T) {
		content := importYAML + "lastmod: 2026-12-16T09:00:00Z\n"
		if err := runDraftsImport(openImportDB(t), []string{"--file", writeImportFile(t, content)}, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("missing file flag", func(t *testing.T) {
		if err := runDraftsImport(openImportDB(t), nil, &bytes.Buffer{}); err == nil {
			t.Fatal("expected usage error")
		}
	})
	t.Run("unreadable file", func(t *testing.T) {
		if err := runDraftsImport(openImportDB(t), []string{"--file", filepath.Join(t.TempDir(), "nope")}, &bytes.Buffer{}); err == nil {
			t.Fatal("expected error")
		}
	})
}
