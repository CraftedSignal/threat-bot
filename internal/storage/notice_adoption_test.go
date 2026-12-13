package storage

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

func TestNoticeAdoptionRequiresExactReviewedBacklogAndNeverSends(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "adopt.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.ConfigureNoticeCapture("authority")
	source := "id: public\nslug: public\ntitle: Owed\n"
	if err := d.CreateDraft(&Draft{ID: "draft", Status: StatusApproved, BriefYAML: source, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	seq, err := d.UpsertPublishOutbox("public", OutboxKindBrief, source)
	if err != nil {
		t.Fatal(err)
	}
	b := NoticeBootstrap{Authority: "authority", Epoch: "epoch", BaselineSource: "reviewed original production deployment", Complete: true, Baseline: feedstore.Source{Root: feedstore.Ref{SHA256: strings.Repeat("a", 64), Size: 100}, Sequence: 1}, Backlog: []NoticeBacklogRow{{ID: "public", Kind: OutboxKindBrief, Seq: seq, PayloadSHA256: NoticeHash(source), Classification: "owed-first-publication", BriefID: "public", PublicPath: "site/content/briefs/public.md", Provenance: "original first editorial handoff", EvidenceSHA256: NoticeHash("frozen original handoff proof"), Adoption: &NoticeAdoption{DraftID: "draft", Kind: "new", SourceYAML: source, Revision: NoticeHash(source), OriginalHandoff: "original-handoff-1", FirstPublication: true}}}}
	b.ManifestDigest = NoticeManifestDigest(b, nil)
	if err := d.SeedNoticeHistory(b, nil); err != nil {
		t.Fatal(err)
	}
	if err := d.NoticeActivationReady("authority", b.ManifestDigest); err == nil {
		t.Fatal("owed backlog activated before adoption")
	}
	rows, _ := d.ListPublishOutbox()
	if _, err := d.UpsertPublishOutbox("extra", OutboxKindBrief, "extra"); err != nil {
		t.Fatal(err)
	}
	unlock, err := d.LockPublication()
	if err != nil {
		t.Fatal(err)
	}
	if err := d.AdoptNoticeBacklogLocked("authority", b.ManifestDigest, rows, adoptionTestProjections(b)); err == nil {
		t.Fatal("extra current row was omitted from adoption")
	}
	unlock()
	extras, _ := d.ListPublishOutbox()
	for _, r := range extras {
		if r.ID == "extra" {
			if err := d.DeletePublishOutboxExact(r); err != nil {
				t.Fatal(err)
			}
		}
	}
	unlock, err = d.LockPublication()
	if err != nil {
		t.Fatal(err)
	}
	if err := d.AdoptNoticeBacklogLocked("authority", b.ManifestDigest, rows, adoptionTestProjections(b)); err != nil {
		t.Fatal(err)
	}
	unlock()
	if err := d.NoticeActivationReady("authority", b.ManifestDigest); err != nil {
		t.Fatal(err)
	}
	intents, err := d.AdoptedNoticeIntentsForOutbox(rows[0])
	if err != nil || len(intents) != 1 || intents[0].Kind != "new" {
		t.Fatalf("immutable adoption missing: %+v %v", intents, err)
	}
	due, err := d.ListDueNotices(time.Now(), 10)
	if err != nil || len(due) != 0 {
		t.Fatal("adoption bypassed publication/served binding")
	}
	after, _ := d.ListPublishOutbox()
	if len(after) != 1 || after[0] != rows[0] {
		t.Fatal("adoption changed frozen outbox bytes")
	}
	unlock, err = d.LockPublication()
	if err != nil {
		t.Fatal(err)
	}
	if err := d.AdoptNoticeBacklogLocked("authority", b.ManifestDigest, rows, adoptionTestProjections(b)); err != nil {
		t.Fatal(err)
	}
	unlock()
	again, _ := d.AdoptedNoticeIntentsForOutbox(rows[0])
	a, _ := json.Marshal(intents)
	z, _ := json.Marshal(again)
	if string(a) != string(z) {
		t.Fatal("adoption retry minted another event")
	}
}

func TestNoticeBacklogSnapshotUsesReadOnlyConsistentRowsAndOwners(t *testing.T) {
	file := filepath.Join(t.TempDir(), "snapshot.db")
	d, err := Open(file)
	if err != nil {
		t.Fatal(err)
	}
	source := "id: public\n"
	if err := d.CreateDraft(&Draft{ID: "owned", Status: StatusApproved, BriefYAML: source, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertPublishOutbox("public", OutboxKindBrief, source); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertPublishOutbox("digest", OutboxKindDigest, "digest"); err != nil {
		t.Fatal(err)
	}
	before, _ := d.ListPublishOutbox()
	d.Close()
	ro, err := OpenReadOnly(file)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	writer, err := Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	changed := false
	got, err := ro.SnapshotNoticeBacklog(func(raw string) (string, error) {
		if !changed {
			changed = true
			if _, err := writer.UpsertPublishOutbox("public", OutboxKindBrief, "newer source"); err != nil {
				return "", err
			}
			if err := writer.UpdateDraftYAML("owned", "newer source"); err != nil {
				return "", err
			}
		}
		return raw, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Rows) != 2 || len(got.Drafts) != 1 || got.Drafts[0].ID != "owned" || got.Rows[0] != before[0] || got.Rows[1] != before[1] {
		t.Fatalf("incomplete exact snapshot: rows=%d owners=%d", len(got.Rows), len(got.Drafts))
	}
	if _, err := ro.db.Exec(`DELETE FROM publish_outbox`); err == nil {
		t.Fatal("snapshot handle allowed data mutation")
	}
}

func TestNoticeAdoptionFailureRollsBackBootstrapAndAllEventCaptures(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "rollback.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.ConfigureNoticeCapture("authority")
	b := NoticeBootstrap{Authority: "authority", Epoch: "epoch", BaselineSource: "reviewed", Complete: true, Baseline: feedstore.Source{Root: feedstore.Ref{SHA256: strings.Repeat("a", 64), Size: 100}, Sequence: 1}}
	for _, id := range []string{"one", "two"} {
		source := "id: " + id
		if err := d.CreateDraft(&Draft{ID: id, Status: StatusApproved, BriefYAML: source, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		seq, err := d.UpsertPublishOutbox(id, OutboxKindBrief, source)
		if err != nil {
			t.Fatal(err)
		}
		b.Backlog = append(b.Backlog, NoticeBacklogRow{ID: id, Kind: OutboxKindBrief, Seq: seq, PayloadSHA256: NoticeHash(source), Classification: "owed-first-publication", BriefID: id, PublicPath: "site/content/briefs/" + id + ".md", Provenance: "original handoff", EvidenceSHA256: NoticeHash("proof"), Adoption: &NoticeAdoption{DraftID: id, Kind: "new", SourceYAML: source, Revision: NoticeHash(source), OriginalHandoff: "original", FirstPublication: true}})
	}
	b.ManifestDigest = NoticeManifestDigest(b, nil)
	rows, _ := d.ListPublishOutbox()
	if _, err := d.db.Exec(`CREATE TRIGGER reject_second_adoption BEFORE INSERT ON notice_intents WHEN NEW.draft_id='two' BEGIN SELECT RAISE(FAIL,'disk failure'); END`); err != nil {
		t.Fatal(err)
	}
	unlock, err := d.LockPublication()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := d.InstallNoticeBootstrapAndAdoptLocked(b, rows, adoptionTestProjections(b)); err == nil {
		t.Fatal("partial adoption accepted")
	}
	for _, table := range []string{"notice_intents", "notice_bootstrap", "notice_backlog_adoptions", "publication_intents"} {
		var n int
		if err := d.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil || n != 0 {
			t.Fatalf("partial adoption left %s: %d %v", table, n, err)
		}
	}
}

func adoptionTestProjections(b NoticeBootstrap) map[string]NoticePublicRevision {
	out := map[string]NoticePublicRevision{}
	for _, r := range b.Backlog {
		out[r.ID] = NoticePublicRevision{BriefID: r.BriefID, PublicPath: r.PublicPath, Ref: feedstore.Ref{SHA256: strings.Repeat("d", 64), Size: 128}, EquivalentSource: func(string) (bool, error) { return false, nil }}
	}
	return out
}
