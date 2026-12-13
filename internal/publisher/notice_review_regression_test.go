package publisher

import (
	"context"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"strings"
	"testing"
	"time"
)

func TestFinalReviewAlreadyPublicMustMatchActualRowIdentity(t *testing.T) {
	p, db, b, _ := noticeAdoptionFixture(t, false)
	historical := outboxBriefYAML("historical", "Actual baseline history")
	if err := p.Publish(historical); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	h, _, err := p.feedStore.ReadHead(context.Background(), feedstore.Feed)
	if err != nil {
		t.Fatal(err)
	}
	b.Baseline = feedstore.Source{Root: h.Root, Sequence: h.Sequence}
	b.History = []storage.NoticeHistory{{BriefID: "historical", PublicPath: "site/content/briefs/2026-02-20-historical.md"}}
	row := &b.Backlog[0]
	row.Classification = "already-public"
	row.BriefID = "historical"
	row.PublicPath = b.History[0].PublicPath
	row.Adoption = nil
	b.ManifestDigest = storage.NoticeManifestDigest(b, b.History)
	if err := p.AdoptNoticeManifest(context.Background(), b); err == nil {
		ready := db.NoticeActivationReady(b.Authority, b.ManifestDigest)
		t.Fatalf("accepted owed row %q as unrelated historical identity %q; activation readiness=%v", row.ID, row.BriefID, ready)
	}
}

func TestFinalReviewAttemptedPublicRevisionCannotReplayThroughAlternateOwner(t *testing.T) {
	for _, equivalent := range []bool{false, true} {
		t.Run(map[bool]string{false: "same-source", true: "equivalent-public-bytes"}[equivalent], func(t *testing.T) {
			p, db, b, source := noticeAdoptionFixture(t, false)
			b.Authority = p.NotificationFingerprint("https://receiver.example/dispatch", "durable-event-v1", b.ManifestDigest, b.Epoch)
			db.ConfigureNoticeCapture(b.Authority)
			if err := p.AdoptNoticeManifest(context.Background(), b); err != nil {
				t.Fatal(err)
			}
			if err := p.PublishEditorial(source); err != nil {
				t.Fatal(err)
			}
			if err := p.Flush(); err != nil {
				t.Fatal(err)
			}
			due, err := db.ListDueNotices(time.Now(), 10)
			if err != nil || len(due) != 1 {
				t.Fatalf("first due=%d err=%v", len(due), err)
			}
			original := due[0].NoticeBinding
			if err := db.MarkNoticeAttemptExact(original); err != nil {
				t.Fatal(err)
			}
			if err := db.AcceptNoticeExact(original, time.Now()); err != nil {
				t.Fatal(err)
			}
			if equivalent {
				source += "\n# source annotation does not change public projection\n"
			}
			if err := db.CreateDraft(&storage.Draft{ID: "alternate-owner", Status: storage.StatusApproved, BriefYAML: source, CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			seq, err := db.UpsertPublishOutbox("owed", storage.OutboxKindBrief, source)
			if err != nil {
				t.Fatal(err)
			}
			b.Epoch = "next-epoch"
			b.Backlog[0].Seq = seq
			b.Backlog[0].Adoption.DraftID = "alternate-owner"
			b.Backlog[0].PayloadSHA256 = storage.NoticeHash(source)
			b.Backlog[0].Adoption.SourceYAML = source
			b.Backlog[0].Adoption.Revision = storage.NoticeHash(source)
			b.ManifestDigest = storage.NoticeManifestDigest(b, b.History)
			b.Authority = p.NotificationFingerprint("https://receiver.example/dispatch", "durable-event-v1", b.ManifestDigest, b.Epoch)
			db.ConfigureNoticeCapture(b.Authority)
			if err := p.AdoptNoticeManifest(context.Background(), b); err != nil {
				return
			}
			if err := p.PublishEditorial(source); err != nil {
				t.Fatal(err)
			}
			if err := p.Flush(); err != nil {
				t.Fatal(err)
			}
			due, err = db.ListDueNotices(time.Now(), 10)
			if err != nil {
				t.Fatal(err)
			}
			if len(due) > 0 {
				t.Fatalf("accepted revision replayed through another current owner: original=%s replacement=%s sameSource=%t", original.Intent.EventID, due[0].Intent.EventID, original.Intent.SourceYAML == due[0].Intent.SourceYAML)
			}

		})
	}
}

func TestAlreadyPublicAdoptionRequiresExactSourceProjectionAndNoNewEvent(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(map[bool]string{false: "exact-history", true: "unpublished-revision"}[changed], func(t *testing.T) {
			p, db, b, source := noticeAdoptionFixture(t, true)
			head, _, err := p.feedStore.ReadHead(context.Background(), feedstore.Feed)
			if err != nil {
				t.Fatal(err)
			}
			b.Baseline = feedstore.Source{Root: head.Root, Sequence: head.Sequence}
			b.History = []storage.NoticeHistory{{BriefID: "owed", PublicPath: b.Backlog[0].PublicPath}}
			b.Backlog[0].Classification = "already-public"
			b.Backlog[0].Adoption = nil
			if changed {
				source = strings.Replace(source, "Owed first publication", "Unpublished source revision", 1)
				seq, err := db.UpsertPublishOutbox("owed", storage.OutboxKindBrief, source)
				if err != nil {
					t.Fatal(err)
				}
				b.Backlog[0].Seq = seq
				b.Backlog[0].PayloadSHA256 = storage.NoticeHash(source)
			}
			b.ManifestDigest = storage.NoticeManifestDigest(b, b.History)
			err = p.AdoptNoticeManifest(context.Background(), b)
			if changed {
				if err == nil {
					t.Fatal("unpublished revision classified already-public")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := db.NoticeActivationReady("authority", b.ManifestDigest); err != nil {
				t.Fatal(err)
			}
			due, err := db.ListDueNotices(time.Now(), 10)
			if err != nil || len(due) != 0 {
				t.Fatal("historical source created subscriber backfill")
			}
		})
	}
}

func TestNoticeAdoptionAllowsDistinctL3ButHoldsEquivalentAttemptedSourceAcrossOwners(t *testing.T) {
	p, db, b, before := noticeAdoptionFixture(t, false)
	b.Authority = p.NotificationFingerprint("https://receiver.example/dispatch", "durable-event-v1", b.ManifestDigest, b.Epoch)
	db.ConfigureNoticeCapture(b.Authority)
	if err := p.AdoptNoticeManifest(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	if err := p.PublishEditorial(before); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	due, err := db.ListDueNotices(time.Now(), 10)
	if err != nil || len(due) != 1 {
		t.Fatalf("initial notice %d %v", len(due), err)
	}
	if err := db.MarkNoticeAttemptExact(due[0].NoticeBinding); err != nil {
		t.Fatal(err)
	}
	if err := db.AcceptNoticeExact(due[0].NoticeBinding, time.Now()); err != nil {
		t.Fatal(err)
	}
	head, _, err := p.feedStore.ReadHead(context.Background(), feedstore.Feed)
	if err != nil {
		t.Fatal(err)
	}
	b.Baseline = feedstore.Source{Root: head.Root, Sequence: head.Sequence}
	b.History = []storage.NoticeHistory{{BriefID: "owed", PublicPath: b.Backlog[0].PublicPath}}
	after := strings.Replace(before, `severity: "high"`, `severity: "critical"`, 1) + "lastmod: \"2026-02-21T10:00:00Z\"\n"
	if err := db.UpdateDraftYAML("owned", after); err != nil {
		t.Fatal(err)
	}
	seq, err := db.UpsertPublishOutbox("owed", storage.OutboxKindBrief, after)
	if err != nil {
		t.Fatal(err)
	}
	b.Epoch = "qualified-later-update"
	r := &b.Backlog[0]
	r.Seq = seq
	r.PayloadSHA256 = storage.NoticeHash(after)
	r.Classification = "owed-l3"
	r.Adoption = &storage.NoticeAdoption{DraftID: "owned", Kind: "l3", SourceYAML: after, Revision: storage.NoticeHash(after), L3: &storage.NoticeL3Qualification{Source: "nvd", Summary: "severity → critical", Route: "merge", BeforeYAML: before, QualifiedAt: time.Now().UTC(), Cooldown: 6 * time.Hour, PublicationValidated: true}}
	b.ManifestDigest = storage.NoticeManifestDigest(b, b.History)
	b.Authority = p.NotificationFingerprint("https://receiver.example/dispatch", "durable-event-v1", b.ManifestDigest, b.Epoch)
	db.ConfigureNoticeCapture(b.Authority)
	if err := p.AdoptNoticeManifest(context.Background(), b); err != nil {
		t.Fatalf("distinct public update was blocked: %v", err)
	}
	if err := p.PublishEditorial(after); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	due, err = db.ListDueNotices(time.Now(), 10)
	if err != nil || len(due) != 1 || due[0].Intent.Kind != "l3" {
		t.Fatalf("legitimate later update lost: %+v %v", due, err)
	}
	if err := db.MarkNoticeAttemptExact(due[0].NoticeBinding); err != nil {
		t.Fatal(err)
	}
	if err := db.AcceptNoticeExact(due[0].NoticeBinding, time.Now()); err != nil {
		t.Fatal(err)
	}
	equivalent := after + "\n# comment-only source change\n"
	if err := db.CreateDraft(&storage.Draft{ID: "alternate-owner", Status: storage.StatusApproved, BriefYAML: equivalent, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	seq, err = db.UpsertPublishOutbox("owed", storage.OutboxKindBrief, equivalent)
	if err != nil {
		t.Fatal(err)
	}
	b.Epoch = "alternate-update-owner"
	r.Seq = seq
	r.PayloadSHA256 = storage.NoticeHash(equivalent)
	r.Adoption.DraftID = "alternate-owner"
	r.Adoption.SourceYAML = equivalent
	r.Adoption.Revision = storage.NoticeHash(equivalent)
	b.ManifestDigest = storage.NoticeManifestDigest(b, b.History)
	b.Authority = p.NotificationFingerprint("https://receiver.example/dispatch", "durable-event-v1", b.ManifestDigest, b.Epoch)
	db.ConfigureNoticeCapture(b.Authority)
	if err := p.AdoptNoticeManifest(context.Background(), b); err == nil {
		t.Fatal("equivalent attempted L3 gained replacement event through another owner")
	}
}
