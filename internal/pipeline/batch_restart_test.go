package pipeline

import (
	"context"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// savedItem is what an earlier visit left of an item.
type savedItem struct {
	state       processingCandidate
	olderPolicy bool
	olderText   bool          // the source said something else then
	olderSearch bool          // another search found it then
	retryIn     time.Duration // 0 is due
	thrownAway  bool          // the draft it is held for was thrown away
}

func (s savedItem) save(t *testing.T, p *Pipeline, item scraper.RawItem) {
	t.Helper()
	if s.olderText {
		item.Content = "An earlier wording. " + item.Content
	}
	if s.olderSearch {
		discovery := *item.Discovery
		discovery.DiscoveryURL = "https://example.com/search?q=old"
		item.Discovery = &discovery
	}
	s.state.Item = item
	var retry time.Time
	if s.retryIn != 0 {
		retry = time.Now().Add(s.retryIn)
	}
	if err := p.saveCandidate(p.processingInputKey(item), s.state, retry); err != nil {
		t.Fatal(err)
	}
	if s.thrownAway {
		if err := p.db.CreateDraft(&storage.Draft{ID: s.state.RebuildDraftID, Source: item.Source, Status: storage.StatusPending, BriefYAML: actionablePathBrief, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if err := p.db.UpdateDraftStatus(s.state.RebuildDraftID, storage.StatusRejected, shelvedReason); err != nil {
			t.Fatal(err)
		}
	}
	if !s.olderPolicy {
		return
	}
	cp, err := p.db.GetProcessingCheckpoint(item.SourceID)
	if err != nil {
		t.Fatal(err)
	}
	var state processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		t.Fatal(err)
	}
	state.PolicyKey = "an older policy"
	payload, err := yaml.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	cp.Payload = string(payload)
	if err := p.db.PutProcessingCheckpoint(*cp); err != nil {
		t.Fatal(err)
	}
}

func finishedBrief() processingCandidate {
	return processingCandidate{BriefYAML: actionablePathBrief, Score: 5, Confidence: 1, Extraction: &ExtractionResult{Summary: "extracted"}}
}

func unwrittenBrief() processingCandidate {
	return processingCandidate{Score: 5, Confidence: 1, Extraction: &ExtractionResult{Summary: "extracted"}, Writing: &briefWriting{}}
}

func rumour() processingCandidate {
	return processingCandidate{Stage: discoveryClaimStage, Extraction: &ExtractionResult{Summary: "extracted"}, ClaimAssessment: &processingClaimAssessment{Outcome: "unsupported"}}
}

func heldFor(draftID string) processingCandidate {
	state := finishedBrief()
	state.ReviewHold, state.RebuildDraftID = true, draftID
	return state
}

func held(state processingCandidate) processingCandidate {
	state.ReviewHold = true
	return state
}

// An item whose saved work no longer counts begins again with quality and
// extraction. Online both cost twice as much as in the batch.
func TestItemThatStartsOverIsBoughtInTheBatch(t *testing.T) {
	for name, saved := range map[string]savedItem{
		"brief of an older policy":           {state: finishedBrief(), olderPolicy: true},
		"brief of an older text":             {state: finishedBrief(), olderText: true},
		"unwritten brief of an older policy": {state: unwrittenBrief(), olderPolicy: true},
		"unwritten brief of an older text":   {state: unwrittenBrief(), olderText: true},
		"quality check that is due":          {state: processingCandidate{QualityRetry: true, QualityRetryAttempts: 1}},
		"quality check of an older text":     {state: processingCandidate{QualityRetry: true, QualityRetryAttempts: 1}, olderText: true, retryIn: time.Hour},
		"hold for a draft thrown away":       {state: heldFor("gone"), thrownAway: true},
	} {
		t.Run(name, func(t *testing.T) {
			p, f, _ := newReadinessPipeline(t)
			item := batchItem("again")
			saved.save(t, p, item)
			if err := p.Process(context.Background(), []scraper.RawItem{item}); err != nil {
				t.Fatal(err)
			}
			if f.cache.live != 0 {
				t.Errorf("%d steps were bought online", f.cache.live)
			}
			var stages []string
			for _, batch := range f.cache.batches {
				for _, request := range batch {
					stages = append(stages, request.Metadata.Stage)
				}
			}
			if len(stages) != 2 || stages[0] != "quality" || stages[1] != "extraction" {
				t.Errorf("the batch got %v, want quality and extraction once each", stages)
			}
			if seen, err := p.db.HasSeen(item.SourceID); err != nil || !seen {
				t.Errorf("the item was not finished: seen=%v err=%v", seen, err)
			}
		})
	}
}

// What these items do after their extraction needs more than this fixture has,
// so only the plan is looked at.
func TestPlanHoldsExactlyTheItemsThatStartOver(t *testing.T) {
	merge := func() processingCandidate {
		state := finishedBrief()
		state.MergeDraftID = "target"
		return state
	}
	// The source says the same, but what was fetched for it has changed.
	fetchedAnew := func(state processingCandidate) processingCandidate {
		state.EvidenceKey = "an older copy"
		return state
	}
	for name, tc := range map[string]struct {
		saved   savedItem
		planned int
	}{
		"rumour of an older policy":                    {savedItem{state: rumour(), olderPolicy: true}, 1},
		"rumour of an older text":                      {savedItem{state: rumour(), olderText: true}, 1},
		"rumour that stands":                           {savedItem{state: rumour()}, 0},
		"rumour found by another search":               {savedItem{state: rumour(), olderSearch: true}, 0},
		"rumour of an older policy, held for a person": {savedItem{state: held(rumour()), olderPolicy: true}, 0},
		"rumour of an older text, held for a person":   {savedItem{state: held(rumour()), olderText: true}, 0},
		"waiting rumour, fetched anew":                 {savedItem{state: fetchedAnew(rumour()), retryIn: time.Hour}, 1},
		"waiting merge, fetched anew":                  {savedItem{state: fetchedAnew(merge()), retryIn: time.Hour}, 1},
		"waiting merge that stands":                    {savedItem{state: merge(), retryIn: time.Hour}, 0},
		"waiting brief, fetched anew":                  {savedItem{state: fetchedAnew(finishedBrief()), retryIn: time.Hour}, 0},
		"brief fetched anew":                           {savedItem{state: fetchedAnew(finishedBrief())}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			p, _, _ := newReadinessPipeline(t)
			item := batchItem("again")
			if tc.saved.state.Stage != "" {
				item.Source = "public-web-social-search"
				item.Discovery = &scraper.DiscoveryContext{Platform: "x", OriginalURL: "https://example.com/post", DiscoveryURL: "https://example.com/search?q=new"}
			}
			tc.saved.save(t, p, item)
			if plan := p.planPrefetch(context.Background(), []scraper.RawItem{item}); len(plan.qualityRequests) != tc.planned || len(plan.candidates) != tc.planned {
				t.Errorf("planned %d quality checks and %d extractions, want %d each", len(plan.qualityRequests), len(plan.candidates), tc.planned)
			}
		})
	}
}

func TestSavedWorkThatStandsIsNotBoughtAgain(t *testing.T) {
	for name, saved := range map[string]savedItem{
		"finished brief":                       {state: finishedBrief()},
		"finished brief that waits":            {state: finishedBrief(), retryIn: time.Hour},
		"unwritten brief":                      {state: unwrittenBrief()},
		"quality check that waits":             {state: processingCandidate{QualityRetry: true, QualityRetryAttempts: 1}, retryIn: time.Hour},
		"hold for a draft that is still there": {state: heldFor("waiting")},
	} {
		t.Run(name, func(t *testing.T) {
			p, f, _ := newReadinessPipeline(t)
			if err := p.db.CreateDraft(&storage.Draft{ID: "waiting", Source: "again", Status: storage.StatusPending, BriefYAML: actionablePathBrief, CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			item := batchItem("again")
			saved.save(t, p, item)
			if err := p.Process(context.Background(), []scraper.RawItem{item}); err != nil {
				t.Fatal(err)
			}
			if f.cache.live != 0 || len(f.cache.batches) != 0 {
				t.Errorf("work that stands was bought again: %d online, %d batches", f.cache.live, len(f.cache.batches))
			}
		})
	}
}
