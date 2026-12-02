package pipeline

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

type rejectingPublicationValidator struct{ shutdownTestPublisher }

func (*rejectingPublicationValidator) ValidatePublication(string) error {
	return errors.New("public feed contract brief.revision: missing revision history")
}

func TestRejectedDraftCannotBeMergedBackIntoPublication(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	p := newDedupTestPipeline(t, db)
	original := "id: retired-brief\ntitle: Retired brief\n"
	if err := db.CreateDraft(&storage.Draft{ID: "retired", Status: storage.StatusRejected, Source: "oss-security", BriefYAML: original, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	item := scraper.RawItem{SourceID: "new-report", Source: "mozilla", Title: "Follow-up", URL: "https://example.com/report"}
	if err := p.mergeIntoDraft(context.Background(), "retired", &ExtractionResult{AffectedVendors: []string{"eMudhra"}}, item); err == nil {
		t.Fatal("structured merge accepted a rejected draft")
	}
	if err := p.mergeAssembledBriefIntoDraft("retired", "id: new-brief\ntitle: Update\n", item); err == nil {
		t.Fatal("assembled merge accepted a rejected draft")
	}
	draft, err := db.GetDraft("retired")
	if err != nil || draft == nil || draft.BriefYAML != original || draft.Status != storage.StatusRejected {
		t.Fatalf("rejected draft changed: draft=%v err=%v", draft, err)
	}
}

func TestMergeHoldsInconsistentApprovedBriefWithoutChangingDraft(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	p := newDedupTestPipeline(t, db)
	p.autoPublish = true
	p.publisher = &shutdownTestPublisher{}
	var logs bytes.Buffer
	p.logger = slog.New(slog.NewTextHandler(&logs, nil))
	base := `id: brief-widget
slug: 2026-10-widget
title: "Widget: Remote code execution (CVE-2026-10001)"
summary: Widget vulnerability
severity: high
published_at: "2026-10-20T00:00:00Z"
content: Widget vulnerability.
cves: [CVE-2026-10001, CVE-2026-10002, CVE-2026-10003, CVE-2026-10004]
affected_vendors: [Acme]
affected_products: [Widget]
references: [https://vendor.example/advisory]
`
	if err := db.CreateDraft(&storage.Draft{ID: "draft-widget", Status: storage.StatusApproved, Source: "nvd", BriefYAML: base, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	item := scraper.RawItem{SourceID: "advisory:widget", Source: "advisory", Title: "Widget update", URL: "https://vendor.example/update", Content: "Widget update applies to Windows."}
	if err := p.mergeIntoDraft(context.Background(), "draft-widget", &ExtractionResult{AffectedOS: []string{"Windows"}}, item); !errors.Is(err, errMergeReviewRequired) {
		t.Fatalf("held merge should report editorial review, got %v", err)
	}
	draft, err := db.GetDraft("draft-widget")
	if err != nil {
		t.Fatal(err)
	}
	if draft.BriefYAML != base || draft.UpdateCount != 0 {
		t.Fatalf("inconsistent update mutated approved draft: count=%d yaml=%s", draft.UpdateCount, draft.BriefYAML)
	}
	seen, err := db.HasSeen(item.SourceID)
	if err != nil {
		t.Fatal(err)
	}
	if !seen || !strings.Contains(logs.String(), "held for editorial review") || strings.Contains(logs.String(), "level=ERROR") {
		t.Fatalf("merge review state: seen=%v logs=%s", seen, logs.String())
	}
}

func TestMergePreflightsPublisherContractBeforeChangingDraft(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	p := newDedupTestPipeline(t, db)
	p.autoPublish = true
	p.publisher = &rejectingPublicationValidator{}
	var logs bytes.Buffer
	p.logger = slog.New(slog.NewTextHandler(&logs, nil))
	base := `id: brief-widget
slug: 2026-10-widget
title: Widget advisory
summary: Widget update
severity: high
published_at: "2026-10-20T00:00:00Z"
content: Widget update.
affected_vendors: [Acme]
affected_products: [Widget]
references: [https://vendor.example/advisory]
`
	if err := db.CreateDraft(&storage.Draft{ID: "draft-widget", Status: storage.StatusApproved, Source: "nvd", BriefYAML: base, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	item := scraper.RawItem{SourceID: "advisory:widget-2", Source: "advisory", Title: "Widget update", URL: "https://vendor.example/update", Content: "Widget update applies to Windows."}
	if err := p.mergeIntoDraft(context.Background(), "draft-widget", &ExtractionResult{AffectedOS: []string{"Windows"}}, item); !errors.Is(err, errMergeReviewRequired) {
		t.Fatalf("held merge should report editorial review, got %v", err)
	}
	draft, err := db.GetDraft("draft-widget")
	if err != nil {
		t.Fatal(err)
	}
	if draft.BriefYAML != base || draft.UpdateCount != 0 || !strings.Contains(logs.String(), "held for editorial review") {
		t.Fatalf("publisher contract failure changed approved draft: count=%d logs=%s", draft.UpdateCount, logs.String())
	}
}

// A rejected DedupUpdate must not be indexed as if the draft accepted it.
func TestPublicationHeldDedupUpdateDoesNotIndexRejectedSource(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := seedMergeReview(t, db)
	item.Revision = item.ContentRevision()
	p := newDedupTestPipeline(t, db)
	p.autoPublish = true
	p.publisher = &rejectingPublicationValidator{}
	var logs bytes.Buffer
	p.logger = slog.New(slog.NewTextHandler(&logs, nil))
	state := processingCandidate{Item: item, Extraction: &ExtractionResult{CVEs: []string{"CVE-2026-9999"}, AffectedVendors: []string{"Acme"}, AffectedProducts: []string{"WidgetServer"}, AffectedOS: []string{"Windows Server 2022"}}, PreCVEs: []string{"CVE-2026-9999"}}
	err := p.finishExtractedItem(context.Background(), p.processingInputKey(item), state, DedupUpdate, []storage.ContentIndexEntry{{DraftID: "draft-existing"}})
	if err != nil {
		t.Fatal(err)
	}
	entries, err := db.FindByCVE("CVE-2026-9999")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.SourceID == item.SourceID {
			t.Fatalf("rejected source was indexed against unchanged draft: %+v", entry)
		}
	}
	if strings.Contains(logs.String(), "DedupUpdate: merged") {
		t.Fatalf("held merge reported as successful: %s", logs.String())
	}
	held, reason, ok, err := db.PipelineQuarantineEvidence(item.SourceID)
	if err != nil || !ok || !strings.Contains(held, "Windows Server 2022") || !strings.Contains(reason, "public feed contract") {
		t.Fatalf("candidate evidence not retained: found=%v err=%v reason=%q candidate=%q", ok, err, reason, held)
	}
	seen, err := db.HasSeenRevision(item.SourceID, item.Revision)
	if err != nil || !seen {
		t.Fatalf("held source not recorded: seen=%v err=%v", seen, err)
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp != nil {
		t.Fatalf("held source left merge checkpoint: cp=%v err=%v", cp, err)
	}
	draft, err := db.GetDraft("draft-existing")
	if err != nil || draft.BriefYAML != mergeReviewYAML {
		t.Fatalf("held source changed approved draft: %v", err)
	}
}
