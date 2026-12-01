package pipeline

import (
	"context"
	"fmt"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"strings"
	"testing"
	"time"
)

func TestQualityAndExtractionSuppressOnlyMarkedExactRSSDuplicate(t *testing.T) {
	block := "The vendor reports that CVE-2026-1234 is not exploitable."
	item := scraper.RawItem{Title: "Security notice", Source: "rss", Content: block + "\n\n" + block + "\n\n---\n\nCorrection: version 3 is affected.", RSSDuplicateBytes: len(block)}
	for name, prompt := range map[string]string{"quality": qualityRequest(item).Prompt, "extraction": extractionRequest(item).Prompt} {
		if strings.Count(prompt, block) != 1 || !strings.Contains(prompt, "Correction: version 3 is affected.") {
			t.Errorf("%s lost evidence or retained duplicate: %q", name, prompt)
		}
	}
	item.RSSDuplicateBytes = 0
	if !strings.Contains(qualityRequest(item).Prompt, block+"\n\n"+block) {
		t.Fatal("legacy queued prompt changed")
	}
}

func TestPrefetchSkipsTimestampOnlyRevisionsButNotCorrections(t *testing.T) {
	for _, corrected := range []bool{false, true} {
		t.Run(fmt.Sprintf("corrected-%v", corrected), func(t *testing.T) {
			p, f := batchTestPipeline(t)
			original := batchItem("rejected-rss-update")
			original.UpdatedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			if err := p.db.MarkSeenRevision(original.SourceID, original.Source, original.Title, original.ContentRevision(), original.EvidenceRevision()); err != nil {
				t.Fatal(err)
			}
			revised := original
			revised.UpdatedAt = revised.UpdatedAt.Add(time.Hour)
			if corrected {
				revised.Content += " Correction: CVE-2026-1234 is not exploitable."
			}
			plan := p.planPrefetch(context.Background(), []scraper.RawItem{revised})
			if corrected && len(plan.qualityRequests) != 1 {
				t.Fatalf("meaningful correction was not evaluated: %+v", plan)
			}
			if !corrected && (len(plan.qualityRequests) != 0 || len(plan.extractionRequests) != 0 || len(plan.candidates) != 0) {
				t.Fatalf("unchanged evidence would buy batch calls: %+v", plan)
			}
			if !corrected {
				if err := p.Process(context.Background(), []scraper.RawItem{revised}); err != nil {
					t.Fatal(err)
				}
				if len(f.batches) != 0 || f.live != 0 {
					t.Fatalf("unchanged evidence caused %d batch and %d live calls", len(f.batches), f.live)
				}
				if seen, err := p.db.HasSeenRevision(revised.SourceID, revised.ContentRevision()); err != nil || !seen {
					t.Fatalf("unchanged revision was not completed: %v %v", seen, err)
				}
			}
		})
	}
}
