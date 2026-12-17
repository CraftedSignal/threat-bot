package pipeline

import (
	"testing"
	"time"
)

func TestOperatorContentIndexEntries(t *testing.T) {
	published := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	yaml := "id: b\nslug: s\ntitle: T\naffected_vendors: [Acme]\naffected_products: [Widget]\nreferences:\n  - https://vendor.example/a\n  - https://vendor.example/b\n"
	entries := OperatorContentIndexEntries("draft-1", "operator", "operator:b", "T", "https://vendor.example/a", published, []string{"CVE-2026-1111", "CVE-2026-2222"}, yaml)
	seen := map[string]bool{}
	for _, e := range entries {
		if e.DraftID != "draft-1" {
			t.Fatalf("row without draft id: %+v", e)
		}
		if e.CVEID != "" {
			seen[e.CVEID] = true
			if e.Source != "operator" || e.SourceID != "operator:b" || e.TitleHash == "" || e.SourcePublishedDay != "2026-12-16" {
				t.Fatalf("incomplete row: %+v", e)
			}
		}
	}
	if len(seen) != 2 || !seen["CVE-2026-1111"] || !seen["CVE-2026-2222"] {
		t.Fatalf("cve rows = %v", seen)
	}
}

func TestOperatorContentIndexEntriesWithoutCVEs(t *testing.T) {
	entries := OperatorContentIndexEntries("draft-1", "operator", "operator:b", "T", "", time.Now(), nil, "id: b\n")
	if len(entries) == 0 {
		t.Fatal("expected at least the title row")
	}
	for _, e := range entries {
		if e.DraftID != "draft-1" {
			t.Fatalf("row without draft id: %+v", e)
		}
	}
}
