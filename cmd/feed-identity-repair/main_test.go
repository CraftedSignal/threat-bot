package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/publisher"
)

func TestRenderCollisionPagesRejectsReservedURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "site", "static", "briefs", "old-brief", "index.html")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("redirect"), 0644); err != nil {
		t.Fatal(err)
	}
	brief := publisher.BundleBrief{ID: "brief-1", Slug: "old-brief", Title: "Initial", Content: "The initial notice records suspicious process activity for analyst review.", PublishedAt: "2026-10-20T00:00:00Z"}
	if _, err := renderCollisionPages(dir, []publisher.BundleBrief{brief}); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("expected reserved URL error, got %v", err)
	}
}
