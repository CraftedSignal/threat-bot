package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

func TestNoticeOperatorExportIsPrivateExactAndDoesNotClassifyBriefs(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "state.db")
	db, err := storage.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	source := "id: original\n"
	if err := db.CreateDraft(&storage.Draft{ID: "owned", Status: storage.StatusApproved, BriefYAML: source, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertPublishOutbox("original", storage.OutboxKindBrief, source); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertPublishOutbox("digest", storage.OutboxKindDigest, "private digest bytes"); err != nil {
		t.Fatal(err)
	}
	before, _ := db.ListPublishOutbox()
	db.Close()
	cfg := &config.Config{DB: config.DBConfig{Path: file}, Publish: config.PublishConfig{Backend: "gcs", ObjectBucket: "never-contact-provider", SiteURL: "https://feed.example", FeedPublicKey: strings.Repeat("a", 64)}}
	output := filepath.Join(dir, "review.json")
	var stdout bytes.Buffer
	if err := runDraftNotifications(context.Background(), cfg, []string{"export", "--out", output}, &stdout); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(output)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("export is not private")
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Snapshot         storage.NoticeBacklogSnapshot
		ManifestTemplate storage.NoticeBootstrap
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Snapshot.Rows) != 2 || len(got.Snapshot.Drafts) != 1 || got.Snapshot.Rows[0] != before[0] || got.Snapshot.Rows[1] != before[1] {
		t.Fatal("export lost exact rows or source ownership")
	}
	if got.ManifestTemplate.Complete || got.ManifestTemplate.Backlog[0].Classification != "unresolved" || got.ManifestTemplate.Backlog[1].Classification != "digest" {
		t.Fatal("export guessed subscriber eligibility")
	}
	if strings.Contains(stdout.String(), source) || strings.Contains(stdout.String(), "private digest bytes") {
		t.Fatal("private source bytes printed in status")
	}
	if err := runDraftNotifications(context.Background(), cfg, []string{"export", "--out", output}, &stdout); err == nil {
		t.Fatal("export overwrote a reviewed snapshot")
	}
}
func TestNoticeOperatorDigestIsOfflineAndManifestParsingIsStrict(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "manifest.json")
	cfg := &config.Config{DB: config.DBConfig{Path: filepath.Join(dir, "must-not-exist.db")}, Publish: config.PublishConfig{Backend: "gcs", ObjectBucket: "offline", SiteURL: "https://feed.example", FeedPublicKey: strings.Repeat("a", 64)}}
	b := storage.NoticeBootstrap{Epoch: "reviewed-transfer"}
	raw, _ := json.Marshal(b)
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runDraftNotifications(context.Background(), cfg, []string{"digest", "--manifest", file}, &out); err != nil {
		t.Fatal(err)
	}
	var result map[string]string
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || len(result["manifest_digest"]) != 64 || len(result["authority_fingerprint"]) != 64 {
		t.Fatal("offline identity missing")
	}
	if _, err := os.Stat(cfg.DB.Path); !os.IsNotExist(err) {
		t.Fatal("offline digest opened/created database")
	}
	if err := runDraftNotifications(context.Background(), cfg, []string{"adopt", "--manifest", file}, &out); err == nil {
		t.Fatal("unreviewed target identity accepted")
	}
	if _, err := os.Stat(cfg.DB.Path); !os.IsNotExist(err) {
		t.Fatal("invalid adoption created database")
	}
	for _, invalid := range []string{`{"Authority":"first","authority":"second"}`, `{"unexpected":1}`, `{} {}`} {
		if err := os.WriteFile(file, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readNoticeManifest(file); err == nil {
			t.Fatalf("ambiguous manifest accepted: %s", invalid)
		}
	}
}

func TestNoticeHeldInspectionIsBoundedReadOnlyAndExcludesPrivateSource(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "held.db")
	db, err := storage.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ id, state, authority string }{{strings.Repeat("a", 64), "conflict", "old-authority"}, {strings.Repeat("b", 64), "accepted", "active"}, {strings.Repeat("c", 64), "conflict", "active"}} {
		if _, err := raw.Exec(`INSERT INTO notice_intents(event_id,kind,draft_id,revision,source_yaml,summary,source,authority,created_at) VALUES(?,'new','owner','revision','PRIVATE SOURCE','PRIVATE SUMMARY','source',?,'2026-12-12T00:00:00Z')`, row.id, row.authority); err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`INSERT INTO notice_delivery(event_id,state,attempts,reason) VALUES(?,?,1,'HTTP 409; operator action required')`, row.id, row.state); err != nil {
			t.Fatal(err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{DB: config.DBConfig{Path: file}}
	var out bytes.Buffer
	if err := runDraftNotifications(context.Background(), cfg, []string{"held", "--limit", "1"}, &out); err != nil {
		t.Fatal(err)
	}
	var first struct {
		Notices   []struct{ EventID, Authority, Reason string }
		NextAfter string
	}
	if err := json.Unmarshal(out.Bytes(), &first); err != nil {
		t.Fatal(err)
	}
	if len(first.Notices) != 1 || first.Notices[0].EventID != strings.Repeat("a", 64) || first.Notices[0].Authority != "old-authority" || !strings.Contains(first.Notices[0].Reason, "409") || first.NextAfter != strings.Repeat("a", 64) {
		t.Fatalf("held state invisible or unbounded: %s", out.String())
	}
	if strings.Contains(out.String(), "PRIVATE") {
		t.Fatal("status exposed source or body")
	}
	out.Reset()
	if err := runDraftNotifications(context.Background(), cfg, []string{"held", "--limit", "1", "--after", first.NextAfter}, &out); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out.Bytes(), &first); err != nil {
		t.Fatal(err)
	}
	if len(first.Notices) != 1 || first.Notices[0].EventID != strings.Repeat("c", 64) {
		t.Fatalf("cursor omitted held event: %s", out.String())
	}
	for _, args := range [][]string{{"held", "--limit", "0"}, {"held", "--limit", "101"}, {"held", "--after", "invalid"}, {"held", "--out", "unexpected"}} {
		if err := runDraftNotifications(context.Background(), cfg, args, &out); err == nil {
			t.Fatalf("invalid inspection accepted: %v", args)
		}
	}
	cfg.DB.Path = filepath.Join(dir, "absent.db")
	if err := runDraftNotifications(context.Background(), cfg, []string{"held"}, &out); err == nil {
		t.Fatal("inspection created database")
	}
	if _, err := os.Stat(cfg.DB.Path); !os.IsNotExist(err) {
		t.Fatal("read-only inspection wrote missing database")
	}
}
