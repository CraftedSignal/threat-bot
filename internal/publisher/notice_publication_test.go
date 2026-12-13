package publisher

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

func TestNoticeBindingPrecedesCompletionAndSurvivesRecovery(t *testing.T) {
	p, s, db, _ := storagePublisherFixture(t)
	p.UseSegmented = true
	db.ConfigureNoticeCapture("authority")
	base := paidFeedCommit(t, s, "baseline")
	if err := db.SeedNoticeHistory(storage.NoticeBootstrap{Authority: "authority", Epoch: "epoch", BaselineSource: "reviewed-git-history", ManifestDigest: strings.Repeat("d", 64), Complete: true, Baseline: base}, nil); err != nil {
		t.Fatal(err)
	}
	source := outboxBriefYAML("notice", "Notice title")
	if err := db.CreateDraftWithPublication(&storage.Draft{ID: "draft", Status: storage.StatusPending, BriefYAML: source, CreatedAt: time.Now()}, ""); err != nil {
		t.Fatal(err)
	}
	if err := p.PublishDraft(source, "draft", ""); err != nil {
		t.Fatal(err)
	}
	file, _ := db.PublicationJournalPath()
	raw, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	completed := 0
	p.draftPublished = func(DraftPublication) error {
		var n int
		if err := raw.QueryRow(`SELECT COUNT(*) FROM notice_bindings`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("completion ran before notice binding: %d", n)
		}
		completed++
		if completed == 1 {
			return errors.New("completion disk failure")
		}
		return nil
	}
	if err := p.Flush(); err == nil {
		t.Fatal("callback failure hidden")
	}
	var body []byte
	if err := raw.QueryRow(`SELECT binding FROM notice_bindings`).Scan(&body); err != nil {
		t.Fatalf("remote commit lost notice: %v", err)
	}
	var binding storage.NoticeBinding
	if err := json.Unmarshal(body, &binding); err != nil {
		t.Fatal(err)
	}
	if len(binding.Body) == 0 || binding.Ref.Size <= 0 || binding.AttemptID == "" || binding.Digest == "" {
		t.Fatalf("incomplete committed binding: %+v", binding)
	}
	h, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	if err := p.RecoverPublication(); err != nil {
		t.Fatal(err)
	}
	after, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	if h != after || completed != 2 {
		t.Fatalf("recovery republished or lost callback: %+v %+v %d", h, after, completed)
	}
	var again []byte
	raw.QueryRow(`SELECT binding FROM notice_bindings`).Scan(&again)
	if string(again) != string(body) {
		t.Fatal("recovery rewrote immutable notice")
	}
}

func TestNoticeServedGateRequiresExactCurrentContent(t *testing.T) {
	for _, change := range []string{"unchanged-descendant", "replaced", "deleted", "source-rejected", "source-revised", "source-withdrawn-during-ack", "stale-web", "web-lags"} {
		t.Run(change, func(t *testing.T) {
			p, s, db, _ := storagePublisherFixture(t)
			p.UseSegmented = true
			db.ConfigureNoticeCapture("authority")
			var source, web feedstore.Source
			paidAckServer(t, p, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "" || r.Header.Get("Cache-Control") != "no-cache, no-store" {
					t.Error("unsafe public ack")
				}
				if change == "source-withdrawn-during-ack" {
					if err := db.UpdateDraftStatus("draft", storage.StatusRejected, "withdrawn while acknowledging"); err != nil {
						t.Error(err)
					}
				}
				json.NewEncoder(w).Encode(map[string]any{"schema": "feed-web-ack-v1", "web": web, "source": source})
			})
			base := paidFeedCommit(t, s, "baseline")
			if err := db.SeedNoticeHistory(storage.NoticeBootstrap{Authority: "authority", Epoch: "epoch", BaselineSource: "reviewed-git-history", ManifestDigest: strings.Repeat("d", 64), Complete: true, Baseline: base}, nil); err != nil {
				t.Fatal(err)
			}
			body := outboxBriefYAML("notice", "Notice title")
			if err := db.CreateDraftWithPublication(&storage.Draft{ID: "draft", Status: storage.StatusApproved, BriefYAML: body, CreatedAt: time.Now()}, ""); err != nil {
				t.Fatal(err)
			}
			if err := p.PublishEditorial(body); err != nil {
				t.Fatal(err)
			}
			if err := p.Flush(); err != nil {
				t.Fatal(err)
			}
			due, err := db.ListDueNotices(time.Now(), 10)
			if err != nil || len(due) != 1 {
				t.Fatalf("notice not bound: %+v %v", due, err)
			}
			b := due[0].NoticeBinding
			var wire struct {
				Briefs []map[string]any `json:"briefs"`
			}
			if err := json.Unmarshal(b.Body, &wire); err != nil {
				t.Fatal(err)
			}
			if len(wire.Briefs) != 1 || wire.Briefs[0]["slug"] != "2026-02-20-notice" || wire.Briefs[0]["event_id"] != b.Intent.EventID || wire.Briefs[0]["title"] != "Notice title" {
				t.Fatalf("wrong staged payload: %s", b.Body)
			}
			source = feedstore.Source{Root: b.Root, Sequence: b.Sequence}
			if change == "web-lags" {
				source = base
			}
			web = paidWebCommit(t, s, source, "web")
			switch change {
			case "unchanged-descendant":
				source = paidFeedCommit(t, s, "new-identical-feed")
				web = paidWebCommit(t, s, source, "new-web")
			case "replaced", "deleted":
				h, g, _ := s.ReadHead(context.Background(), feedstore.Feed)
				c := feedstore.Change{Path: b.PublicPath, Data: []byte("---\nslug: replacement\n---\nreplacement"), Kind: "public-input", MediaType: "text/markdown; charset=utf-8", Delete: change == "deleted"}
				out, err := s.Commit(context.Background(), feedstore.Feed, &h, g, feedstore.Operation{ID: "replacement", PayloadSHA256: strings.Repeat("c", 64)}, nil, []feedstore.Change{c})
				if err != nil {
					t.Fatal(err)
				}
				source = feedstore.Source{Root: out.Root, Sequence: out.Sequence}
				web = paidWebCommit(t, s, source, "replaced-web")
			case "source-rejected":
				if err := db.UpdateDraftStatus("draft", storage.StatusRejected, "held"); err != nil {
					t.Fatal(err)
				}
			case "source-revised":
				if err := db.UpdateDraftYAML("draft", body+"\n# revised"); err != nil {
					t.Fatal(err)
				}
			case "stale-web":
				_ = paidWebCommit(t, s, source, "newer-web-selection")
			case "web-lags": // Web was deliberately kept at the baseline above.
			}
			err = p.VerifyNoticeServed(context.Background(), b)
			switch change {
			case "unchanged-descendant":
				if err != nil {
					t.Fatal(err)
				}
			case "replaced", "deleted", "source-rejected", "source-revised", "source-withdrawn-during-ack":
				if !errors.Is(err, storage.ErrNoticeSuperseded) {
					t.Fatalf("stale notice not skipped: %v", err)
				}
			default:
				if err == nil || errors.Is(err, storage.ErrNoticeSuperseded) {
					t.Fatalf("unproved public selection must defer: %v", err)
				}
			}
		})
	}
}

func TestNoticeMissingBaselineCommitsHistoryWithoutBackfill(t *testing.T) {
	p, _, db, _ := storagePublisherFixture(t)
	p.UseSegmented = true
	db.ConfigureNoticeCapture("authority")
	body := outboxBriefYAML("old", "Existing history")
	if err := db.CreateDraftWithPublication(&storage.Draft{ID: "old", Status: storage.StatusApproved, BriefYAML: body, CreatedAt: time.Now()}, ""); err != nil {
		t.Fatal(err)
	}
	if err := p.PublishEditorial(body); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	due, err := db.ListDueNotices(time.Now(), 100)
	if err != nil || len(due) != 0 {
		t.Fatalf("missing baseline backfilled mail: %+v %v", due, err)
	}
	historical, err := db.NoticeHistoryContains("authority", "old", "site/content/briefs/2026-02-20-old.md")
	if err != nil || !historical {
		t.Fatalf("public history missing: %v %v", historical, err)
	}
}

func TestNoticeLostLocalReceiptOrBindingRecoversFrozenEvent(t *testing.T) {
	for _, failure := range []string{"receipt", "binding"} {
		t.Run(failure, func(t *testing.T) {
			p, s, db, _ := storagePublisherFixture(t)
			p.UseSegmented = true
			db.ConfigureNoticeCapture("authority")
			base := paidFeedCommit(t, s, "baseline")
			if err := db.SeedNoticeHistory(storage.NoticeBootstrap{Authority: "authority", Epoch: "epoch", BaselineSource: "reviewed-git-history", ManifestDigest: strings.Repeat("d", 64), Complete: true, Baseline: base}, nil); err != nil {
				t.Fatal(err)
			}
			body := outboxBriefYAML("notice", "Notice title")
			if err := db.CreateDraftWithPublication(&storage.Draft{ID: "draft", Status: storage.StatusPending, BriefYAML: body, CreatedAt: time.Now()}, ""); err != nil {
				t.Fatal(err)
			}
			intents, _ := db.NoticeIntentsForRevision("draft", body)
			if len(intents) != 1 {
				t.Fatal("intent missing")
			}
			if err := p.PublishDraft(body, "draft", ""); err != nil {
				t.Fatal(err)
			}
			file, _ := db.PublicationJournalPath()
			raw, err := sql.Open("sqlite", file)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			trigger := `CREATE TRIGGER fail_notice BEFORE INSERT ON notice_bindings BEGIN SELECT RAISE(FAIL,'binding disk failure'); END`
			if failure == "receipt" {
				trigger = `CREATE TRIGGER fail_notice BEFORE UPDATE ON publication_attempts WHEN NEW.state='committed' BEGIN SELECT RAISE(FAIL,'receipt disk failure'); END`
			}
			if _, err := raw.Exec(trigger); err != nil {
				t.Fatal(err)
			}
			called := 0
			p.draftPublished = func(DraftPublication) error { called++; return nil }
			if err := p.Flush(); err == nil {
				t.Fatal("disk failure hidden")
			}
			if called != 0 {
				t.Fatal("completion ran before durable binding")
			}
			a, err := db.UnresolvedPublicationAttempt("feed")
			if err != nil || a == nil {
				t.Fatalf("attempt not retained: %+v %v", a, err)
			}
			plan := append([]byte(nil), a.Plan...)
			h, _, err := s.ReadHead(context.Background(), feedstore.Feed)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := raw.Exec(`DROP TRIGGER fail_notice`); err != nil {
				t.Fatal(err)
			}
			// New process-like publisher has no pending projections and cannot render old source.
			restarted := New("", p.publicKey, nil, p.logger, WithBackend("gcs"), WithOutbox(db), WithPublicationSettings(p.settings), WithDraftPublished(func(DraftPublication) error { called++; return nil }))
			restarted.feedStore = s
			if err := restarted.RecoverPublication(); err != nil {
				t.Fatal(err)
			}
			after, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
			if h != after || called != 1 {
				t.Fatal("restart replayed remote publication")
			}
			var sealed, wire []byte
			if err := raw.QueryRow(`SELECT plan FROM publication_attempts WHERE id=?`, a.ID).Scan(&sealed); err != nil {
				t.Fatal(err)
			}
			if string(sealed) != string(plan) {
				t.Fatal("recovery rerendered frozen plan")
			}
			if err := raw.QueryRow(`SELECT binding FROM notice_bindings WHERE event_id=?`, intents[0].EventID).Scan(&wire); err != nil {
				t.Fatal(err)
			}
			var b storage.NoticeBinding
			json.Unmarshal(wire, &b)
			if b.Intent.EventID != intents[0].EventID || b.AttemptID != a.ID || b.Ref.Size <= 0 {
				t.Fatalf("wrong recovered binding: %+v", b)
			}
		})
	}
}

func TestNoticeRawMaintenanceCannotManufactureNEW(t *testing.T) {
	p, s, db, _ := storagePublisherFixture(t)
	p.UseSegmented = true
	db.ConfigureNoticeCapture("authority")
	base := paidFeedCommit(t, s, "baseline")
	if err := db.SeedNoticeHistory(storage.NoticeBootstrap{Authority: "authority", Epoch: "epoch", BaselineSource: "reviewed-git-history", ManifestDigest: strings.Repeat("d", 64), Complete: true, Baseline: base}, nil); err != nil {
		t.Fatal(err)
	}
	body := outboxBriefYAML("notice", "Notice title")
	if err := db.CreateDraftWithPublication(&storage.Draft{ID: "draft", Status: storage.StatusApproved, BriefYAML: body, CreatedAt: time.Now()}, ""); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(body); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	due, err := db.ListDueNotices(time.Now(), 10)
	if err != nil || len(due) != 0 {
		t.Fatalf("raw maintenance manufactured mail: %+v %v", due, err)
	}
}

func TestNoticePublicationPurposeSurvivesDurableOutboxWithoutDraftCallback(t *testing.T) {
	for _, purpose := range []string{"editorial", "maintenance"} {
		raw, err := encodeDraftOutboxPayload(draftOutboxPayload{BriefYAML: "id: one", Purpose: purpose})
		if err != nil {
			t.Fatal(err)
		}
		payload, err := decodeDraftOutboxPayload(raw)
		if err != nil || payload.BriefYAML != "id: one" || payload.Purpose != purpose || len(payload.Drafts) != 0 {
			t.Fatalf("purpose-only outbox cannot round trip: %+v %v", payload, err)
		}
	}
}

func TestNoticeProjectionUsesActualStagedPublicIdentity(t *testing.T) {
	p, _, db, _ := storagePublisherFixture(t)
	db.ConfigureNoticeCapture("authority")
	stopped := errors.New("test stopped before commit")
	err := p.withAtomicPublication("identity", func() error {
		path := "site/content/briefs/public.md"
		body := []byte("---\nbrief_id: preserved-public-id\nslug: preserved-slug\ntitle: Public title\n---\nPublic body\n")
		if _, err := p.stageStorageFile(path, body); err != nil {
			return err
		}
		if err := p.captureNoticeProjection("source-row-id", path, body); err != nil {
			return err
		}
		if got := p.storageTx.notices["source-row-id"].BriefID; got != "preserved-public-id" {
			t.Errorf("notice history used source identity rather than actual Markdown identity: %q", got)
		}
		return stopped
	})
	if !errors.Is(err, stopped) {
		t.Fatal(err)
	}
}

func TestNoticeSealRejectsPublicPathOverwrittenAfterProjection(t *testing.T) {
	p, _, db, _ := storagePublisherFixture(t)
	db.ConfigureNoticeCapture("authority")
	source := outboxBriefYAML("notice", "Original source")
	if err := db.CreateDraftWithPublication(&storage.Draft{ID: "owned", Status: storage.StatusApproved, BriefYAML: source, CreatedAt: time.Now()}, ""); err != nil {
		t.Fatal(err)
	}
	if err := p.PublishDraft(source, "owned", ""); err != nil {
		t.Fatal(err)
	}
	p.captureOutbox = true
	stopped := errors.New("stopped before remote commit")
	err := p.withAtomicPublication("projection overwrite", func() error {
		brief, err := ParseBriefYAML(source)
		if err != nil {
			return err
		}
		path, body, _, publish, err := RenderPublicBriefMarkdown(*brief, nil)
		if err != nil || !publish {
			t.Fatalf("fixture rendering: %v", err)
		}
		if _, err := p.stageStorageFile(path, body); err != nil {
			return err
		}
		if err := p.captureNoticeProjection(brief.ID, path, body); err != nil {
			return err
		}
		if _, err := p.stageStorageFile(path, append(body, []byte("\nreplacement bytes\n")...)); err != nil {
			return err
		}
		if err := p.sealStorageNotices(p.storageTx.attempt, &storagePlan{}); err == nil {
			t.Error("notice sealed an earlier projection absent from final candidate")
		}
		return stopped
	})
	if !errors.Is(err, stopped) {
		t.Fatal(err)
	}
}
