package pipeline

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

func TestSplunkSourceReviewEventCountsNewCommittedHoldsOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	control, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	var logs bytes.Buffer
	p := New(Config{DB: db, Logger: slog.New(slog.NewJSONHandler(&logs, nil))})
	item := scraper.RawItem{Source: "splunk-escu", SourceID: "splunk-escu:abcdef12:detections/endpoint/private.yml", Title: "private title", Content: "private evidence"}
	state := processingCandidate{Item: item, RebuildDraftID: "private-draft"}
	key := p.processingInputKey(item)
	if _, err = control.Exec(`CREATE TRIGGER reject_review BEFORE INSERT ON pipeline_quarantine BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	if err = p.holdSplunkRevision(key, state, item.Content); err == nil {
		t.Fatal("expected failed review transaction")
	}
	if logs.Len() != 0 {
		t.Fatalf("failed hold logged: %s", logs.String())
	}
	if _, err = control.Exec(`DROP TRIGGER reject_review`); err != nil {
		t.Fatal(err)
	}
	if err = p.holdSplunkRevision(key, state, item.Content); err != nil {
		t.Fatal(err)
	}
	if err = p.ensureSplunkRevisionVisible(key, state); err != nil {
		t.Fatal(err)
	}
	item.Content = "new private evidence"
	state.Item = item
	if err = p.holdSplunkRevision(p.processingInputKey(item), state, item.Content); err != nil {
		t.Fatal(err)
	}

	decoder := json.NewDecoder(&logs)
	var events []map[string]any
	for decoder.More() {
		var event map[string]any
		if err = decoder.Decode(&event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	if len(events) != 2 {
		t.Fatalf("got %d events, want exactly one per newly committed hold: %+v", len(events), events)
	}
	for _, event := range events {
		if event["msg"] != "splunk source revision held for review" || event["level"] != "INFO" || len(event) != 3 {
			t.Fatalf("unexpected or potentially identifying event: %+v", event)
		}
		if _, ok := event["time"]; !ok {
			t.Fatalf("missing timestamp: %+v", event)
		}
	}
}
