package publisher

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

func noticeAdoptionFixture(t *testing.T, alreadyServed bool) (*Publisher, *storage.DB, storage.NoticeBootstrap, string) {
	t.Helper()
	p, s, db, _ := storagePublisherFixture(t)
	p.UseSegmented = true
	db.ConfigureNoticeCapture("authority")
	base := paidFeedCommit(t, s, "baseline")
	source := outboxBriefYAML("owed", "Owed first publication")
	if alreadyServed {
		if err := p.Publish(source); err != nil {
			t.Fatal(err)
		}
		if err := p.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.CreateDraft(&storage.Draft{ID: "owned", Status: storage.StatusApproved, BriefYAML: source, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	seq, err := db.UpsertPublishOutbox("owed", storage.OutboxKindBrief, source)
	if err != nil {
		t.Fatal(err)
	}
	b := storage.NoticeBootstrap{Authority: "authority", Epoch: "reviewed-transfer", Complete: true, BaselineSource: "reviewed last successful public production deployment", Baseline: base, Backlog: []storage.NoticeBacklogRow{{ID: "owed", Kind: storage.OutboxKindBrief, Seq: seq, PayloadSHA256: storage.NoticeHash(source), Classification: "owed-first-publication", BriefID: "owed", PublicPath: "site/content/briefs/2026-02-20-owed.md", Provenance: "original first editorial handoff receipt", EvidenceSHA256: storage.NoticeHash("immutable original receipt"), Adoption: &storage.NoticeAdoption{DraftID: "owned", Kind: "new", SourceYAML: source, Revision: storage.NoticeHash(source), FirstPublication: true, OriginalHandoff: "original-first-handoff"}}}}
	b.ManifestDigest = storage.NoticeManifestDigest(b, b.History)
	return p, db, b, source
}
func TestNoticeReviewedAdoptionCapturesAndBindsOwedNEWWithoutBackfillInference(t *testing.T) {
	for _, served := range []bool{false, true} {
		t.Run(map[bool]string{false: "first commit", true: "exact public no-op"}[served], func(t *testing.T) {
			p, db, b, source := noticeAdoptionFixture(t, served)
			if err := p.AdoptNoticeManifest(context.Background(), b); err != nil {
				t.Fatal(err)
			}
			rows, _ := db.ListPublishOutbox()
			if len(rows) != 1 || rows[0].Payload != source {
				t.Fatal("adoption changed original outbox bytes")
			}
			events, err := db.AdoptedNoticeIntentsForOutbox(rows[0])
			if err != nil || len(events) != 1 {
				t.Fatalf("original owed event missing: %+v %v", events, err)
			}
			id := events[0].EventID
			due, _ := db.ListDueNotices(time.Now(), 10)
			if len(due) != 0 {
				t.Fatal("adoption bypassed committed/served gate")
			}
			if err := db.NoticeActivationReady("authority", b.ManifestDigest); err != nil {
				t.Fatal(err)
			}
			if err := p.AdoptNoticeBacklog(context.Background(), "authority", b.ManifestDigest); err != nil {
				t.Fatal(err)
			}
			// Normal durable handoff can enrich callback metadata without changing this logical event.
			if err := p.PublishEditorial(source); err != nil {
				t.Fatal(err)
			}
			if err := p.Flush(); err != nil {
				t.Fatal(err)
			}
			due, err = db.ListDueNotices(time.Now(), 10)
			if err != nil || len(due) != 1 || due[0].Intent.EventID != id {
				t.Fatalf("owed event lost or replaced at seal: %+v %v", due, err)
			}
			var payload struct {
				Briefs []map[string]any `json:"briefs"`
			}
			if err := json.Unmarshal(due[0].Body, &payload); err != nil {
				t.Fatal(err)
			}
			if len(payload.Briefs) != 1 || payload.Briefs[0]["event_id"] != id || payload.Briefs[0]["is_update"] != nil {
				t.Fatal("owed NEW projection changed")
			}
		})
	}
}
func TestNoticeAdoptionFailsClosedOnChangedOrUntrustedEvidence(t *testing.T) {
	for _, failure := range []string{"extra", "omitted", "payload", "source", "revision", "provenance", "handoff", "identity", "unresolved", "incomparable", "already-public", "history-omission", "digest-as-brief", "previously-dispatched"} {
		t.Run(failure, func(t *testing.T) {
			p, db, b, source := noticeAdoptionFixture(t, false)
			switch failure {
			case "extra":
				_, _ = db.UpsertPublishOutbox("extra", storage.OutboxKindDigest, "extra")
			case "omitted":
				b.Backlog = nil
			case "payload":
				_, _ = db.UpsertPublishOutbox("owed", storage.OutboxKindBrief, source+"\n# changed")
			case "source":
				if err := db.UpdateDraftYAML("owned", source+"\n# changed"); err != nil {
					t.Fatal(err)
				}
			case "revision":
				b.Backlog[0].Adoption.Revision = strings.Repeat("b", 64)
			case "provenance":
				b.Backlog[0].Provenance = ""
			case "handoff":
				b.Backlog[0].Adoption.OriginalHandoff = ""
			case "identity":
				b.Backlog[0].BriefID = "invented-identity"
			case "unresolved":
				b.Backlog[0].Classification = "unresolved"
			case "incomparable":
				b.Baseline.Root = feedstore.Ref{SHA256: strings.Repeat("f", 64), Size: 100}
			case "already-public", "history-omission":
				// Publish real bytes first and pin that actual public baseline.
				if err := p.Publish(source); err != nil {
					t.Fatal(err)
				}
				if err := p.Flush(); err != nil {
					t.Fatal(err)
				}
				head, _, err := p.feedStore.ReadHead(context.Background(), feedstore.Feed)
				if err != nil {
					t.Fatal(err)
				}
				b.Baseline = feedstore.Source{Root: head.Root, Sequence: head.Sequence}
				seq, err := db.UpsertPublishOutbox("owed", storage.OutboxKindBrief, source)
				if err != nil {
					t.Fatal(err)
				}
				b.Backlog[0].Seq = seq
				if failure == "already-public" {
					b.History = []storage.NoticeHistory{{BriefID: "owed", PublicPath: b.Backlog[0].PublicPath}}
				}
			case "previously-dispatched":
				if err := db.RecordL3Dispatch("owned", time.Now().UTC()); err != nil {
					t.Fatal(err)
				}
			case "digest-as-brief":
				b.Backlog[0].Kind = storage.OutboxKindDigest
			}
			b.ManifestDigest = storage.NoticeManifestDigest(b, b.History)
			if err := p.AdoptNoticeManifest(context.Background(), b); err == nil {
				t.Fatalf("unsafe adoption accepted: %s", failure)
			}
			bootstrap, err := db.NoticeBootstrap("authority")
			if err != nil || bootstrap != nil {
				t.Fatalf("failed adoption partially installed bootstrap: %+v %v", bootstrap, err)
			}
			due, _ := db.ListDueNotices(time.Now(), 100)
			if len(due) != 0 {
				t.Fatal("failed adoption created due mail")
			}
		})
	}
}

func TestNoticeReviewedL3AdoptionRetainsOriginalQualificationAndPublishesUpdate(t *testing.T) {
	p, s, db, _ := storagePublisherFixture(t)
	p.UseSegmented = true
	db.ConfigureNoticeCapture("authority")
	before := outboxBriefYAML("owed", "Owed critical escalation")
	if err := p.Publish(before); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	head, _, err := s.ReadHead(context.Background(), feedstore.Feed)
	if err != nil {
		t.Fatal(err)
	}
	after := strings.Replace(before, `severity: "high"`, `severity: "critical"`, 1) + "lastmod: \"2026-02-21T10:00:00Z\"\n"
	if err := db.CreateDraft(&storage.Draft{ID: "owned", Status: storage.StatusApproved, BriefYAML: after, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	seq, err := db.UpsertPublishOutbox("owed", storage.OutboxKindBrief, after)
	if err != nil {
		t.Fatal(err)
	}
	path := "site/content/briefs/2026-02-20-owed.md"
	b := storage.NoticeBootstrap{Authority: "authority", Epoch: "epoch", BaselineSource: "reviewed original public deployment", Complete: true, Baseline: feedstore.Source{Root: head.Root, Sequence: head.Sequence}, History: []storage.NoticeHistory{{BriefID: "owed", PublicPath: path}}, Backlog: []storage.NoticeBacklogRow{{ID: "owed", Kind: storage.OutboxKindBrief, Seq: seq, PayloadSHA256: storage.NoticeHash(after), Classification: "owed-l3", BriefID: "owed", PublicPath: path, Provenance: "original critical escalation qualification receipt", EvidenceSHA256: storage.NoticeHash("original proof"), Adoption: &storage.NoticeAdoption{DraftID: "owned", Kind: "l3", SourceYAML: after, Revision: storage.NoticeHash(after), L3: &storage.NoticeL3Qualification{Source: "nvd", Summary: "severity → critical", Route: "merge", BeforeYAML: before, QualifiedAt: time.Now().UTC(), Cooldown: 6 * time.Hour, PublicationValidated: true}}}}}
	b.ManifestDigest = storage.NoticeManifestDigest(b, b.History)
	if err := p.AdoptNoticeManifest(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	if err := p.PublishEditorial(after); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	due, err := db.ListDueNotices(time.Now(), 10)
	if err != nil || len(due) != 1 {
		t.Fatalf("owed update missing: %d %v", len(due), err)
	}
	var wire struct {
		Briefs []map[string]any `json:"briefs"`
	}
	if err := json.Unmarshal(due[0].Body, &wire); err != nil {
		t.Fatal(err)
	}
	if due[0].Intent.Kind != "l3" || wire.Briefs[0]["is_update"] != true || wire.Briefs[0]["update_summary"] != "severity → critical" {
		t.Fatal("original L3 evidence or update projection changed")
	}
}
