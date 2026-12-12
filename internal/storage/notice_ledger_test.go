package storage

import (
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"path/filepath"
	"testing"
	"time"
)

func TestNoticeLedgerMigrationIsIndependentOfPublicationOutbox(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "notices.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, table := range []string{"notice_intents", "notice_bindings", "notice_candidates", "public_notice_history", "notice_bootstrap"} {
		var n int
		if err := d.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil {
			t.Fatalf("durable ledger %s missing: %v", table, err)
		}
	}
}

func TestNoticeCaptureFailureRollsBackEditorialDraft(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "notices.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	// Configuration is intentionally local to this process handle; legacy callers capture nothing.
	d.ConfigureNoticeCapture("authority")
	if _, err := d.db.Exec(`CREATE TRIGGER reject_notice BEFORE INSERT ON notice_intents BEGIN SELECT RAISE(FAIL,'disk failure'); END`); err != nil {
		t.Fatal(err)
	}
	err = d.CreateDraftWithPublication(&Draft{ID: "draft", Status: StatusPending, BriefYAML: "title: first", CreatedAt: time.Now()}, "")
	if err == nil {
		t.Fatal("source committed without notice")
	}
	got, err := d.GetDraft("draft")
	if err == nil && got != nil {
		t.Fatal("partial draft survived")
	}
	var n int
	if err := d.db.QueryRow("SELECT COUNT(*) FROM publication_intents").Scan(&n); err != nil || n != 0 {
		t.Fatalf("handoff survived: %d %v", n, err)
	}
}

func TestNoticeCaptureIsStableAndConditionalUpdateRollsBack(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "notices.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.ConfigureNoticeCapture("authority")
	if err := d.CreateDraftWithPublication(&Draft{ID: "draft", Status: StatusApproved, BriefYAML: "old", CreatedAt: time.Now()}, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateDraftYAMLWithPublication("draft", "old", true, false); err != nil {
		t.Fatal(err)
	}
	intents, err := d.NoticeIntentsForRevision("draft", "old")
	if err != nil || len(intents) != 1 || len(intents[0].EventID) != 64 {
		t.Fatalf("duplicate or missing immutable event: %+v %v", intents, err)
	}
	update := &NoticeUpdate{Summary: "exploited", Source: "cisa-kev"}
	if _, err := d.db.Exec(`CREATE TRIGGER reject_update_notice BEFORE INSERT ON notice_intents WHEN NEW.kind='l3' BEGIN SELECT RAISE(FAIL,'disk failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordDraftUpdateIfUnchanged("draft", "old", "new", UpdateEvent{At: time.Now(), Level: "L3"}, "kev", true, update); err == nil {
		t.Fatal("update committed without L3 event")
	}
	got, _ := d.GetDraft("draft")
	if got.BriefYAML != "old" || got.UpdateCount != 0 {
		t.Fatalf("partial update: %+v", got)
	}
}

func TestNoticeBootstrapNeverCreatesEventsAndRequiresEveryRetainedRow(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "notices.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.ConfigureNoticeCapture("authority")
	seq, err := d.UpsertPublishOutbox("digest", OutboxKindDigest, "history")
	if err != nil {
		t.Fatal(err)
	}
	b := NoticeBootstrap{Authority: "authority", Epoch: "reviewed-transfer", BaselineSource: "git:e78:previous-success", ManifestDigest: NoticeHash("reviewed manifest"), Complete: true, Baseline: feedstore.Source{Sequence: 1, Root: feedstore.Ref{SHA256: NoticeHash("root"), Size: 100}}}
	if err := d.SeedNoticeHistory(b, nil); err == nil {
		t.Fatal("incomplete backlog accepted")
	}
	b.Backlog = []NoticeBacklogRow{{ID: "digest", Kind: OutboxKindDigest, Seq: seq, PayloadSHA256: NoticeHash("history"), Classification: "digest"}}
	if err := d.SeedNoticeHistory(b, []NoticeHistory{{BriefID: "public", PublicPath: "site/content/briefs/public.md"}}); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.db.QueryRow("SELECT COUNT(*) FROM notice_intents").Scan(&n); err != nil || n != 0 {
		t.Fatalf("baseline made mail: %d %v", n, err)
	}
	if err := d.NoticeActivationReady("authority", NoticeHash("wrong")); err == nil {
		t.Fatal("mismatched activation accepted")
	}
	if err := d.NoticeActivationReady("authority", b.ManifestDigest); err != nil {
		t.Fatal(err)
	}
}

func TestNoticeBootstrapCannotChangeHistoricalCoverageOnReplay(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "notices.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	b := NoticeBootstrap{Authority: "authority", Epoch: "epoch", BaselineSource: "reviewed", ManifestDigest: NoticeHash("manifest"), Complete: true, Baseline: feedstore.Source{Sequence: 1, Root: feedstore.Ref{SHA256: NoticeHash("root"), Size: 100}}}
	history := []NoticeHistory{{BriefID: "public", PublicPath: "site/content/briefs/public.md"}}
	if err := d.SeedNoticeHistory(b, history); err != nil {
		t.Fatal(err)
	}
	if err := d.SeedNoticeHistory(b, nil); err == nil {
		t.Fatal("same manifest silently accepted a different historical coverage set")
	}
}
