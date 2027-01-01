package main

import (
	"context"
	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/failures"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Run the exact construction/startup-catchup predicates from runScraper without
// running a service, any provider initialization, or remote publication.
func TestFinalReviewGCSNotificationPublisherMustNotEnableAutomaticDigestWork(t *testing.T) {
	cfg := &config.Config{DB: config.DBConfig{Path: filepath.Join(t.TempDir(), "state.db")}, Publish: config.PublishConfig{Backend: "gcs", ObjectBucket: "never-contact-provider", SiteURL: "https://example.org", FeedPublicKey: strings.Repeat("a", 64)}}
	cfg.Pipeline.AutoPublish = false
	db, err := storage.Open(cfg.DB.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	source := "id: approved\nslug: approved\ntitle: Existing approved brief\nsummary: Existing approved summary\ncontent: Existing approved body\nseverity: high\npublished_at: " + now.Add(-30*time.Hour).Format(time.RFC3339) + "\n"
	if err := db.CreateDraft(&storage.Draft{ID: "owned", Status: storage.StatusApproved, BriefYAML: source, Source: "nvd", CreatedAt: now.Add(-30 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	pub, verifier := newServicePublishers(cfg, nil, logger, nil, db)
	if verifier == nil {
		t.Fatal("GCS notification verifier unavailable")
	}
	daily, weekly := now.Add(-72*time.Hour), now
	if pub != nil {
		catchUpDigests(context.Background(), db, pub, &daily, &weekly, logger, failures.New(failures.Config{Logger: logger}), nil)
	}
	rows, err := db.ListPublishOutbox()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) > 0 {
		t.Fatalf("auto_publish=false generated %d automatic digest publication rows; first=%s", len(rows), rows[0].ID)
	}
	cfg.Pipeline.AutoPublish = true
	pub, verifier = newServicePublishers(cfg, nil, logger, nil, db)
	if pub == nil || verifier == nil {
		t.Fatal("automatic GCS publisher unavailable when enabled")
	}
	catchUpDigests(context.Background(), db, pub, &daily, &weekly, logger, failures.New(failures.Config{Logger: logger}), nil)
	rows, err = db.ListPublishOutbox()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("enabled automatic digest work stopped")
	}
}
