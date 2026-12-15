package main

import (
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

func TestServicePublisherBuffersToOutbox(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "threat-bot.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := &config.Config{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	pub := newServicePublisher(cfg, func() string { return "" }, logger, nil, db)
	err = pub.Publish("id: \"brief-1\"\nslug: \"2026-02-20-one\"\ntitle: \"One\"\nsummary: \"s\"\ncontent: A security notice records suspicious host activity for analyst review.\nseverity: \"high\"\npublished_at: \"2026-02-20T10:00:00Z\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if rows, _ := db.ListPublishOutbox(); len(rows) != 1 {
		t.Fatalf("service publisher did not use the outbox: %+v", rows)
	}
}

type fakeRestorer struct {
	restored   int
	restoreErr error
	flushErr   error
	flushes    int
}

func (f *fakeRestorer) RestoreOutbox() (int, error) { return f.restored, f.restoreErr }
func (f *fakeRestorer) Flush() error                { f.flushes++; return f.flushErr }

func TestFlushRestoredFlushesOnlyWhenSomethingRestored(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, tc := range map[string]struct {
		f     fakeRestorer
		wants int
	}{
		"nothing restored": {fakeRestorer{}, 0},
		"restored":         {fakeRestorer{restored: 2}, 1},
		"flush fails":      {fakeRestorer{restored: 2, flushErr: errors.New("boom")}, 1},
		"restore fails":    {fakeRestorer{restored: 2, restoreErr: errors.New("boom")}, 0},
	} {
		f := tc.f
		flushRestored(&f, logger)
		if f.flushes != tc.wants {
			t.Errorf("%s: flushes = %d, want %d", name, f.flushes, tc.wants)
		}
	}
}

func TestGCSCommandPublisherNeedsJournalAndNoGitAuth(t *testing.T) {
	cfg := &config.Config{}
	cfg.Publish.Backend = "gcs"
	cfg.Publish.ObjectBucket = "test-feed"
	cfg.Publish.FeedPublicKey = strings.Repeat("a", 64)
	cfg.Publish.SiteURL = "https://example.org"
	// Partial App config would fail if this path touched GitHub auth.
	cfg.GitHub.AppID = 123
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := newCommandPublisher(cfg, logger, nil, nil); err == nil {
		t.Fatal("GCS command accepted missing journal")
	}
	db, err := storage.Open(filepath.Join(t.TempDir(), "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	pub, err := newCommandPublisher(cfg, logger, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = pub.Publish("id: brief-1\nslug: 2026-02-20-one\ntitle: One\nsummary: s\ncontent: A security notice records suspicious host activity for analyst review.\nseverity: high\npublished_at: 2026-02-20T10:00:00Z\n"); err != nil {
		t.Fatal(err)
	}
	rows, _ := db.ListPublishOutbox()
	if len(rows) != 1 {
		t.Fatal("command did not persist work")
	}
}

func TestGitExactRetirementCommandRetainsPublicationJournal(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "test-token-no-network")
	cfg := &config.Config{}
	cfg.Publish.Backend = "git"
	cfg.Publish.RepoSlug = "test/feed"
	cfg.Publish.FeedPublicKey = strings.Repeat("a", 64)
	db, err := storage.Open(filepath.Join(t.TempDir(), "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	pub, err := newCommandPublisher(cfg, logger, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.RetireExactBriefInFavourOf("duplicate", "duplicate", "canonical"); err != nil {
		t.Fatalf("current Git maintenance command cannot queue an exact retirement: %v", err)
	}
	rows, err := db.ListPublishOutbox()
	if err != nil || len(rows) != 0 {
		t.Fatalf("exactness was downgraded into an ordinary outbox row: %+v %v", rows, err)
	}
	_, err = db.BeginPublicationAttempt("feed", "unresolved-storage-work", "other-config", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newCommandPublisher(cfg, logger, db, nil); err == nil {
		t.Fatal("exact retirement command dropped the unresolved publication rollback guard")
	}
}

// Only the long-running service prunes feed objects. Every command-line
// publisher must leave pruning off even when publish.object_retention is set.
func TestOnlyTheServicePublisherPrunesFeedObjects(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "test-token-no-network")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := storage.Open(filepath.Join(t.TempDir(), "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	newCfg := func(backend string) *config.Config {
		cfg := &config.Config{}
		cfg.Publish.Backend = backend
		cfg.Publish.RepoSlug = "test/feed"
		cfg.Publish.FeedPublicKey = strings.Repeat("a", 64)
		cfg.Publish.SiteURL = "https://example.org"
		cfg.Publish.ObjectBucket = "test-feed"
		cfg.Publish.ObjectRetention = 7 * 24 * time.Hour
		cfg.Pipeline.AutoPublish = true
		return cfg
	}
	service, _ := newServicePublishers(newCfg("git"), func() string { return "token" }, logger, nil, db, servicePublisherOptions(paidadmission.New())...)
	if service == nil || !service.ObjectPruningEnabled() {
		t.Fatal("the service publisher does not prune")
	}
	if newServicePublisher(newCfg("git"), func() string { return "token" }, logger, nil, db).ObjectPruningEnabled() {
		t.Fatal("a service-shaped publisher without the service options prunes")
	}
	for _, backend := range []string{"git", "gcs"} {
		cfg := newCfg(backend)
		cfg.Publish.RepoSlug = "test/feed"
		pub, err := newCommandPublisher(cfg, logger, db, nil)
		if err != nil {
			t.Fatal(err)
		}
		if pub.ObjectPruningEnabled() {
			t.Fatalf("%s command publisher prunes", backend)
		}
	}
}
