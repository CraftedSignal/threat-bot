package pipeline

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

type roundupHoldFixture struct {
	db                  *storage.DB
	p                   *Pipeline
	item                scraper.RawItem
	state               processingCandidate
	cp                  storage.ProcessingCheckpoint
	checks, extractions *int
}

func newRoundupHoldFixture(t *testing.T) roundupHoldFixture {
	t.Helper()
	db := mustOpenTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	seed := newDedupTestPipeline(t, db)
	seed.roundupConsolidation = true
	first, firstExtraction := msrcItem("probe-first", "CVE-2026-1000")
	if !seed.routeToRoundup(context.Background(), first, firstExtraction) {
		t.Fatal("roundup seed not routed")
	}
	entries, err := db.FindByVendorCycle(vendorCycleKey("Microsoft", time.Now().UTC()))
	if err != nil || len(entries) != 1 {
		t.Fatalf("roundup index: %+v %v", entries, err)
	}
	item, extraction := msrcItem("probe-held", "CVE-2026-1001")
	checks, extractions := new(int), new(int)
	p := mergeReviewPipeline(t, db, checks, extractions, nil)
	p.roundupConsolidation = true
	if err := p.mergeIntoDraft(context.Background(), entries[0].DraftID, extraction, item); !errors.Is(err, errMergeReviewRequired) {
		t.Fatalf("initial hold: %v", err)
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("held checkpoint: %+v %v", cp, err)
	}
	var state processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		t.Fatal(err)
	}
	if !state.ReviewHold || state.MergeRejectedDigest == "" || state.MergeOriginalExtraction == nil || *checks != 1 {
		t.Fatalf("missing rejected assessment: checks=%d", *checks)
	}
	return roundupHoldFixture{db, p, item, state, *cp, checks, extractions}
}

func changeRoundupContext(t *testing.T, f roundupHoldFixture) *storage.Draft {
	t.Helper()
	draft, err := f.db.GetDraft(f.state.MergeDraftID)
	if err != nil {
		t.Fatal(err)
	}
	var fm map[string]any
	if err := yaml.Unmarshal([]byte(draft.BriefYAML), &fm); err != nil {
		t.Fatal(err)
	}
	fm["summary"] = "Unrelated roundup editorial context changed."
	encoded, err := yaml.Marshal(fm)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.UpdateDraftYAML(draft.ID, string(encoded)); err != nil {
		t.Fatal(err)
	}
	draft, err = f.db.GetDraft(draft.ID)
	if err != nil {
		t.Fatal(err)
	}
	return draft
}

func TestAuthoritativeRoundupHeldDeltaSurvivesUnrelatedTargetChange(t *testing.T) {
	f := newRoundupHoldFixture(t)
	pub := &shutdownTestPublisher{}
	f.p.autoPublish, f.p.publisher = true, pub
	before := changeRoundupContext(t, f)
	raw, reason, visible, err := f.db.PipelineQuarantineEvidence(f.item.SourceID)
	if err != nil || !visible {
		t.Fatalf("review evidence: %v", err)
	}
	for range 3 {
		preserved, err := f.p.preserveHeldMerge(context.Background(), f.item, f.state, f.cp)
		if err != nil || !preserved {
			t.Fatalf("unchanged roundup delta not preserved: %v %v", preserved, err)
		}
	}
	if err := f.p.processItem(context.Background(), f.item); err != nil {
		t.Fatal(err)
	}
	if *f.checks != 1 || *f.extractions != 0 {
		t.Fatalf("repeated paid work: checks=%d extraction=%d", *f.checks, *f.extractions)
	}
	if pub.publishes != 0 || pub.flushes != 0 {
		t.Fatal("probe reached publisher")
	}
	after, err := f.db.GetDraft(before.ID)
	if err != nil || !reflect.DeepEqual(after, before) {
		t.Fatalf("probe wrote roundup: %v", err)
	}
	cp, err := f.db.GetProcessingCheckpoint(f.item.SourceID)
	if err != nil || cp == nil || *cp != f.cp {
		t.Fatalf("probe changed checkpoint: %v", err)
	}
	gotRaw, gotReason, gotVisible, err := f.db.PipelineQuarantineEvidence(f.item.SourceID)
	if err != nil || !gotVisible || gotRaw != raw || gotReason != reason {
		t.Fatalf("probe changed review evidence: %v", err)
	}
}

func TestAuthoritativeRoundupHeldProbePreservesNewerReview(t *testing.T) {
	f := newRoundupHoldFixture(t)
	changeRoundupContext(t, f)
	raw := f.cp.Payload + "\nnew_review: changed\n"
	reason := "merge into canonical draft " + f.state.MergeDraftID + " held for editorial review: newer findings"
	_, err := f.db.EnsureMergeReviewHold(storage.MergeReviewHold{SourceID: f.item.SourceID, Source: f.item.Source, Title: f.item.Title, RawOutput: raw, Reason: reason, InputKey: f.cp.InputKey, AttemptID: "newer-review"})
	if err != nil {
		t.Fatal(err)
	}
	preserved, err := f.p.preserveHeldMerge(context.Background(), f.item, f.state, f.cp)
	if err != nil || preserved {
		t.Fatalf("newer review was not retained: %v %v", preserved, err)
	}
	gotRaw, gotReason, visible, err := f.db.PipelineQuarantineEvidence(f.item.SourceID)
	if err != nil || !visible || gotRaw != raw || gotReason != reason {
		t.Fatalf("newer review changed: %v", err)
	}
	if *f.checks != 1 {
		t.Fatal("newer review caused paid call")
	}
}

func TestAuthoritativeRoundupHeldProbeKeepsDatabaseErrorsOperational(t *testing.T) {
	f := newRoundupHoldFixture(t)
	if err := f.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.p.processItem(context.Background(), f.item); err == nil || errors.Is(err, errMergeReviewRequired) {
		t.Fatalf("database failure became editorial verdict: %v", err)
	}
	if *f.checks != 1 {
		t.Fatal("database failure caused paid call")
	}
}

func TestAuthoritativeRoundupChangedEvidenceReassesses(t *testing.T) {
	for _, change := range []string{"source", "policy"} {
		t.Run(change, func(t *testing.T) {
			f := newRoundupHoldFixture(t)
			if change == "source" {
				f.item.Content += " Corrected source evidence."
			} else {
				f.p.processingPolicy += "changed assessment contract"
			}
			err := f.p.mergeIntoDraft(context.Background(), f.state.MergeDraftID, cloneMergeProbeExtraction(f.state.MergeOriginalExtraction), f.item)
			if !errors.Is(err, errMergeReviewRequired) || *f.checks != 2 {
				t.Fatalf("changed %s did not get a fresh assessment: checks=%d err=%v", change, *f.checks, err)
			}
		})
	}
}

func TestAuthoritativeRoundupNewAssessmentProviderFailureRemainsRetryable(t *testing.T) {
	f := newRoundupHoldFixture(t)
	providerErr := errors.New("provider unavailable")
	p := mergeReviewPipeline(t, f.db, f.checks, f.extractions, providerErr)
	p.processingPolicy += "changed assessment contract"
	for range 2 {
		err := p.mergeIntoDraft(context.Background(), f.state.MergeDraftID, cloneMergeProbeExtraction(f.state.MergeOriginalExtraction), f.item)
		if !errors.Is(err, errMergeRelevanceUnavailable) || errors.Is(err, errMergeReviewRequired) {
			t.Fatalf("provider failure became editorial verdict: %v", err)
		}
	}
	if *f.checks != 2 {
		t.Fatalf("provider backoff lost: checks=%d", *f.checks)
	}
	cp, err := f.db.GetProcessingCheckpoint(f.item.SourceID)
	if err != nil || cp == nil || !time.Now().Before(cp.RetryAt) {
		t.Fatalf("retry checkpoint missing: %+v %v", cp, err)
	}
	var state processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		t.Fatal(err)
	}
	if state.ReviewHold || state.MergeAttempts != 1 {
		t.Fatalf("provider failure consumed retry budget or held verdict: held=%v attempts=%d", state.ReviewHold, state.MergeAttempts)
	}
}

func TestAuthoritativeRoundupHeldProbeRejectsChangedAssessmentInputs(t *testing.T) {
	for _, change := range []string{"source", "policy", "delta", "nonauthoritative", "campaign"} {
		t.Run(change, func(t *testing.T) {
			f := newRoundupHoldFixture(t)
			before := changeRoundupContext(t, f)
			item := f.item
			extraction := cloneMergeProbeExtraction(f.state.MergeOriginalExtraction)
			switch change {
			case "source":
				item.Content += " Corrected source evidence."
			case "policy":
				f.p.processingPolicy += "changed grounding semantics"
			case "delta":
				// Withdrawing the incoming CVE changes the applied claims to empty.
				extraction.CVEs = nil
			case "nonauthoritative":
				item.Source = "research"
				item.URL = "https://research.example/report"
			case "campaign":
				var fm map[string]any
				if err := yaml.Unmarshal([]byte(before.BriefYAML), &fm); err != nil {
					t.Fatal(err)
				}
				fm["tags"], fm["slug"] = []string{"campaign", "clickfix"}, "2026-12-clickfix-campaign"
				encoded, err := yaml.Marshal(fm)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.db.UpdateDraftYAML(before.ID, string(encoded)); err != nil {
					t.Fatal(err)
				}
				before, err = f.db.GetDraft(before.ID)
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx := context.WithValue(context.Background(), heldMergeProbeKey{}, heldMergeProbe{digest: f.state.MergeRejectedDigest})
			err := f.p.unionIntoDraft(ctx, before.ID, extraction, item)
			if !errors.Is(err, errMergeHeldDeltaChanged) {
				t.Fatalf("changed %s did not require assessment: %v", change, err)
			}
			if *f.checks != 1 || *f.extractions != 0 {
				t.Fatalf("probe made paid call: checks=%d extraction=%d", *f.checks, *f.extractions)
			}
			after, err := f.db.GetDraft(before.ID)
			if err != nil || !reflect.DeepEqual(after, before) {
				t.Fatalf("changed-input probe wrote target: %v", err)
			}
		})
	}
}

func TestAuthoritativeRoundupHeldProbeRetainsConcurrentCheckpoint(t *testing.T) {
	f := newRoundupHoldFixture(t)
	changeRoundupContext(t, f)
	newer := f.cp
	newer.RetryAt = time.Now().UTC().Add(time.Hour)
	if err := f.db.PutProcessingCheckpoint(newer); err != nil {
		t.Fatal(err)
	}
	preserved, err := f.p.preserveHeldMerge(context.Background(), f.item, f.state, f.cp)
	if preserved || err == nil || !strings.Contains(err.Error(), "checkpoint changed") {
		t.Fatalf("stale probe did not detect replacement: %v %v", preserved, err)
	}
	current, err := f.db.GetProcessingCheckpoint(f.item.SourceID)
	if err != nil || current == nil || *current != newer {
		t.Fatalf("concurrent checkpoint lost: %v", err)
	}
	if *f.checks != 1 {
		t.Fatal("concurrent checkpoint caused paid call")
	}
}
