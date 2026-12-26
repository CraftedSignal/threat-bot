package pipeline

import (
	"context"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// Failure modes: first-CVE/URL/title/fingerprint overlap consumes subjects the
// selected canonical draft cannot accept; pre- and post-extraction disagree;
// a real source revision stops going to its editor; complete coverage is lost.
func TestMultiSubjectReportRequiresCompleteDedupTarget(t *testing.T) {
	for _, complete := range []bool{false, true} {
		t.Run(map[bool]string{false: "partial", true: "complete"}[complete], func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			cves := "cves: [CVE-2099-8001]\n"
			if complete {
				cves = "cves: [CVE-2099-8001, CVE-2099-8002]\n"
			}
			brief := recoveryBase + recoveryNarrative + cves
			if err := db.CreateDraft(&storage.Draft{ID: "canonical", Status: storage.StatusApproved, Source: "cisa-kev", BriefYAML: brief, CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			if err := db.IndexContent(&storage.ContentIndexEntry{CVEID: "CVE-2099-8001", DraftID: "canonical", Source: "cisa-kev", SourceID: "cisa-kev:original", CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			p := New(Config{DB: db, Logger: quietLogger()})
			item := scraper.RawItem{Source: "jpcert", SourceID: "jpcert:multiple", Title: "Widget CVE-2099-8001 and CVE-2099-8002", Content: "Two distinct vulnerabilities affect WidgetServer."}
			decision, _, _ := p.dedup.CheckPreExtraction(item)
			post, _ := p.dedup.CheckPostExtraction(item, &ExtractionResult{CVEs: []string{"CVE-2099-8001", "CVE-2099-8002"}})
			if (decision != DedupNew) != complete || (post != DedupNew) != complete {
				t.Fatalf("complete=%v: pre=%v post=%v", complete, decision, post)
			}
			if !complete {
				_, done, err := p.routePreExtraction(context.Background(), p.processingInputKey(item), processingCandidate{Item: item})
				if err != nil || done {
					t.Fatalf("partly covered report consumed before new subjects could be processed: done=%v err=%v", done, err)
				}
				if seen, err := db.HasSeen(item.SourceID); err != nil || seen {
					t.Fatalf("uncovered source was marked seen: %v %v", seen, err)
				}
			}
		})
	}
}
