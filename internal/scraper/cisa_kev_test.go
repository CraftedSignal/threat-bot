package scraper

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

func TestCISAKEV_Poll(t *testing.T) {
	today := time.Now().UTC().Format("2006-01-02")
	old := time.Now().Add(-30 * 24 * time.Hour).UTC().Format("2006-01-02")

	catalog := kevCatalog{
		Title:          "Test KEV",
		CatalogVersion: "1",
		Count:          2,
		Vulnerabilities: []kevVulnerability{
			{
				CVEID:             "CVE-2026-1234",
				VendorProject:     "Acme",
				Product:           "Widget",
				VulnerabilityName: "RCE in Widget",
				DateAdded:         today,
				ShortDescription:  "Remote code execution",
				RequiredAction:    "Apply updates",
				DueDate:           today,
			},
			{
				CVEID:             "CVE-2025-9999",
				VendorProject:     "OldCo",
				Product:           "Legacy",
				VulnerabilityName: "Old vuln",
				DateAdded:         old,
				ShortDescription:  "Old vulnerability",
				RequiredAction:    "Mitigate",
				DueDate:           old,
			},
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(catalog)
	}))
	defer srv.Close()

	c := NewCISAKEV(nil)
	c.client, c.url = srv.Client(), srv.URL

	items, err := c.Poll(context.Background(), time.Now().Add(-7*24*time.Hour))
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 item (old filtered), got %d", len(items))
	}
	if items[0].Metadata["cve"] != "CVE-2026-1234" {
		t.Errorf("expected CVE-2026-1234, got %q", items[0].Metadata["cve"])
	}
	if items[0].Source != "cisa-kev" {
		t.Errorf("expected source 'cisa-kev', got %q", items[0].Source)
	}
}

// A brief may attribute exploitation only to a URL its source contains. The
// catalog page is that URL for a KEV listing, so the item has to name it, as a
// token of its own that a URL comparison finds.
func TestKEVItemNamesItsCatalogPage(t *testing.T) {
	items := kevItems(&kevCatalog{Vulnerabilities: []kevVulnerability{{CVEID: "CVE-2099-5004", VendorProject: "Example", Product: "Widget", DateAdded: "2099-01-02"}}}, time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC))
	if len(items) != 1 || !strings.Contains(items[0].Content, " "+KEVCatalogURL+", ") {
		t.Fatalf("KEV item does not name its catalog page: %+v", items)
	}
}

func TestKEVItemsRetainsEntireCursorDay(t *testing.T) {
	catalog := &kevCatalog{Vulnerabilities: []kevVulnerability{
		{CVEID: "CVE-2026-1001", DateAdded: "2026-07-13"},
		{CVEID: "CVE-2026-1002", DateAdded: "2026-07-14"},
		{CVEID: "CVE-2026-1003", DateAdded: "2026-07-15"},
	}}
	since := time.Date(2026, 7, 14, 15, 30, 0, 0, time.FixedZone("test", 2*60*60))
	got := kevItems(catalog, since)
	if len(got) != 2 || got[0].Metadata["cve"] != "CVE-2026-1002" || got[1].Metadata["cve"] != "CVE-2026-1003" {
		t.Fatalf("cursor-day entry dropped or old entry included: %+v", got)
	}
}

func TestCISAKEVRunnerDeliversLaterSameDayOnceAcrossRestart(t *testing.T) {
	now := time.Now().UTC()
	if now.Hour() == 23 && now.Minute() == 59 && now.Second() >= 55 {
		t.Skip("test crosses UTC calendar boundary")
	}
	date := now.Format("2006-01-02")
	catalog := kevCatalog{Vulnerabilities: []kevVulnerability{{CVEID: "CVE-2026-1001", DateAdded: date, VendorProject: "Acme", Product: "One"}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(catalog) }))
	defer srv.Close()
	path := t.TempDir() + "/db"
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.SaveScraperState("cisa-kev", now.Add(-time.Millisecond), ""); err != nil {
		t.Fatal(err)
	}
	source := NewCISAKEV(nil)
	source.client, source.url = srv.Client(), srv.URL
	runner := NewRunner(db, testLogger(), time.Nanosecond)
	runner.RegisterWithInterval(source, time.Hour)
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	other := RawItem{SourceID: "anchor:old", Source: "anchor-source", Title: "other source", PublishedAt: dayStart}
	runner.RegisterWithInterval(anchorSourceScraper{item: other}, time.Hour)
	runner.entries[1].lastPoll = time.Time{}
	first, err := runner.PollAll(context.Background())
	if err != nil || len(first) != 1 || first[0].Metadata["cve"] != "CVE-2026-1001" {
		t.Fatalf("first delivery: %+v %v", first, err)
	}
	if seen, err := db.HasSeen(other.SourceID); err != nil || !seen {
		t.Fatalf("other source freshness behavior changed: seen=%v err=%v", seen, err)
	}
	if err := db.MarkSeenRevision(first[0].SourceID, first[0].Source, first[0].Title, first[0].ContentRevision()); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	catalog.Vulnerabilities = append(catalog.Vulnerabilities, kevVulnerability{CVEID: "CVE-2026-1002", DateAdded: date, VendorProject: "Acme", Product: "Two"})
	runner = NewRunner(db, testLogger(), time.Nanosecond)
	runner.RegisterWithInterval(source, time.Hour)
	second, err := runner.PollAll(context.Background())
	if err != nil || len(second) != 1 || second[0].Metadata["cve"] != "CVE-2026-1002" {
		t.Fatalf("later same-day delivery: %+v %v", second, err)
	}
	if err := db.MarkSeenRevision(second[0].SourceID, second[0].Source, second[0].Title, second[0].ContentRevision()); err != nil {
		t.Fatal(err)
	}
	runner.entries[0].lastPoll = time.Time{}
	third, err := runner.PollAll(context.Background())
	if err != nil || len(third) != 0 {
		t.Fatalf("seen entry delivered twice: %+v %v", third, err)
	}
}
