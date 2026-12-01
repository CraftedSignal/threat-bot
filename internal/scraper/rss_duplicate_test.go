package scraper

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

func TestRSSDuplicateContentKeepsRevisionAndDistinctEvidence(t *testing.T) {
	feed := `<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel><title>Fixture</title><link>https://example.invalid</link><description>Fixture</description><item><guid>same</guid><title>Same</title><description><![CDATA[Exact evidence.]]></description><content:encoded><![CDATA[Exact evidence.]]></content:encoded></item><item><guid>different</guid><title>Different</title><description><![CDATA[Exact evidence.]]></description><content:encoded><![CDATA[Exact evidence. Correction: CVE-2026-1234 is not exploitable.]]></content:encoded></item></channel></rss>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, feed) }))
	defer server.Close()
	items, err := NewRSS("fixture", server.URL).Poll(context.Background(), time.Time{})
	if err != nil || len(items) != 2 {
		t.Fatalf("items=%v err=%v", items, err)
	}
	same := items[0]
	if same.ModelContent() != "Exact evidence." {
		t.Fatalf("duplicate not suppressed: %q", same.ModelContent())
	}
	legacy := same
	legacy.RSSDuplicateBytes = 0
	if same.EvidenceRevision() != legacy.EvidenceRevision() || same.ContentRevision() != legacy.ContentRevision() {
		t.Fatal("normalization changed durable source identity")
	}
	same.Content += "\n\n---\n\nAdditional source evidence."
	if got := same.ModelContent(); got != "Exact evidence.\n\n---\n\nAdditional source evidence." {
		t.Fatalf("lost enrichment: %q", got)
	}
	if items[1].ModelContent() != items[1].Content {
		t.Fatal("distinct evidence was suppressed")
	}
}

func TestRSSQueuedLegacyInputIsPreservedAcrossRollout(t *testing.T) {
	for _, marker := range []int{0, len("Same evidence.")} {
		t.Run(fmt.Sprintf("queued-marker-%d", marker), func(t *testing.T) {
			db, err := storage.Open(t.TempDir() + "/state.db")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			legacy := RawItem{SourceID: "fixture:item", Source: "fixture", Title: "Fixture", Content: "Same evidence.\n\nSame evidence.", PublishedAt: time.Now().Add(-time.Minute)}
			legacy.RSSDuplicateBytes = marker
			legacy.Revision = legacy.ContentRevision()
			payload, _ := json.Marshal(legacy)
			if err := db.CommitIngestion("fixture", time.Time{}, []storage.IngestionCandidate{{SourceID: legacy.SourceID, Source: legacy.Source, Revision: legacy.Revision, Payload: string(payload)}}); err != nil {
				t.Fatal(err)
			}
			current := legacy
			current.RSSDuplicateBytes = len("Same evidence.")
			runner := NewRunner(db, testLogger(), time.Hour)
			runner.RegisterWithInterval(duplicateFixtureScraper{current}, time.Hour)
			items, err := runner.PollAll(context.Background())
			if err != nil || len(items) != 1 {
				t.Fatalf("items=%v err=%v", items, err)
			}
			if items[0].RSSDuplicateBytes != marker || items[0].ModelContent() != legacy.ModelContent() {
				t.Fatal("queued request changed and could duplicate a pending paid batch")
			}
		})
	}
}

func TestRSSDuplicateMarkerFailsClosedIfContentChanges(t *testing.T) {
	item := RawItem{Content: "CVE-2026-1234 is exploitable.\n\nCVE-2026-1234 is not exploitable.", RSSDuplicateBytes: len("CVE-2026-1234 is exploitable.")}
	if item.ModelContent() != item.Content {
		t.Fatal("a meaningful correction was suppressed")
	}
}

type duplicateFixtureScraper struct{ item RawItem }

func (s duplicateFixtureScraper) Name() string { return "fixture" }
func (s duplicateFixtureScraper) Poll(context.Context, time.Time) ([]RawItem, error) {
	return []RawItem{s.item}, nil
}
