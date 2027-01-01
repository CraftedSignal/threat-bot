package pipeline

import (
	"cmp"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// Failure cases: repeat the same model until it passes; send only its finding
// instead of the full brief/source; ignore a review blocker or error; buy a new
// review for a legacy paid request; override local identity/evidence validation.
func TestGroundingReviewIndependentlyChecksTheWholeRejectedBrief(t *testing.T) {
	for _, kind := range []string{"accept", "block", "unavailable", "invalid-evidence", "legacy", "primary-accepted"} {
		t.Run(kind, func(t *testing.T) {
			primaryCalls, reviewCalls := 0, 0
			source := "CVE-2099-4001: Example Harbor versions 1.0 through 2.3 permit a configuration change."
			if kind == "block" {
				source += " Example Harbor is fixed in 2.4."
			}
			var originalPrompt, originalSystem string
			primary := referenceTestLLM{respond: func(_ context.Context, prompt, system string, _ *llm.Schema, out any) error {
				primaryCalls++
				originalPrompt, originalSystem = prompt, system
				if kind == "primary-accepted" {
					return llm.DecodeStructured(`{"issues":[]}`, out)
				}
				return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"content","brief_quote":"The supplied source does not identify a fixed release.","reason":"A source gap is not a vendor statement."}]}`, out)
			}}
			review := referenceTestLLM{respond: func(ctx context.Context, prompt, system string, _ *llm.Schema, out any) error {
				reviewCalls++
				if reviewCalls == 1 && (prompt != originalPrompt || system != originalSystem || !strings.Contains(prompt, source) || !strings.Contains(prompt, "The supplied source does not identify a fixed release.")) {
					t.Fatal("review must independently check the identical full source, brief and factual/completeness contract")
				}
				if reviewCalls == 1 && llm.CallMetadataFromContext(ctx).Stage != "grounding_review" {
					t.Fatal("review inference lacks distinct cost attribution")
				}
				switch kind {
				case "unavailable":
					return errors.New("synthetic review unavailable")
				case "block":
					return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"content","brief_quote":"The supplied source does not identify a fixed release.","reason":"The source explicitly supplies a fixed release."}]}`, out)
				case "invalid-evidence":
					return llm.DecodeStructured(`{"issues":[{"kind":"material_omission","field":"content","subject":"Other Product","source_quote":"invented","reason":"Missing a fix."}]}`, out)
				default:
					return llm.DecodeStructured(`{"issues":[]}`, out)
				}
			}}
			checker := NewGroundingChecker(primary).WithReviewClient(review).WithLogger(quietLogger())
			checker.retained = kind == "legacy"
			brief := strings.Replace(syntheticIncompleteBrief, "content: Example Harbor permits a configuration change.", "content: Example Harbor versions 1.0 through 2.3 permit a configuration change. The supplied source does not identify a fixed release.", 1)
			result, err := checker.Recheck(context.Background(), "Example Harbor", source, brief)
			if primaryCalls != 1 || reviewCalls > 2 {
				t.Fatalf("unbounded checks: primary=%d review=%d", primaryCalls, reviewCalls)
			}
			if kind == "unavailable" || kind == "invalid-evidence" {
				if err == nil || result != nil {
					t.Fatalf("failed independent review must hold: result=%+v err=%v", result, err)
				}
				return
			}
			if err != nil || result == nil || result.Grounded != (kind == "accept" || kind == "primary-accepted") {
				t.Fatalf("review decision not enforced: result=%+v err=%v", result, err)
			}
			if want := kind == "legacy" || kind == "primary-accepted"; (reviewCalls == 0) != want {
				t.Fatalf("review called for already accepted or retained request: %d", reviewCalls)
			}
		})
	}
}

// A correction costs a fraction of a second opinion, so it comes first, and the
// second opinion decides where the correction settled nothing. Failure cases:
// a claim is published although the second opinion rejected it, or on the first
// model's second thoughts about it; a brief is held for good on the word of the
// first model alone; one dispute buys two second opinions.
func TestSecondOpinionFollowsTheCorrection(t *testing.T) {
	const otherClaim = "Operators sell the access to other groups."
	claim := func(quote, reason string) groundingReport {
		return groundingReport{Issues: []groundingIssue{{Kind: groundingKindUnsupported, Field: "content", BriefQuote: quote, Reason: reason}}}
	}
	brief := func(claims ...string) string {
		return keptClaimBrief("Review Windows process creation telemetry for cmd.exe. " + strings.Join(claims, " "))
	}
	accept, outage := groundingReport{}, errors.New("synthetic outage")
	noBrief := &InvalidBriefYAMLError{Err: errors.New("synthetic broken YAML"), Raw: "title: ["}
	disputed, confirmed := claim(keptClaimSentence, "The source reports no exploit chain."), claim(keptClaimSentence, "No kernel exploit is described.")
	other := claim(otherClaim, "The source names no buyers.")
	unusable := groundingReport{Issues: []groundingIssue{{Kind: groundingKindMaterialOmission, Field: "content", Subject: "Other Product", SourceQuote: "invented", Reason: "Missing a fix."}}}
	const asked = "grounding grounding_repair grounding_review"
	for name, tc := range map[string]struct {
		first, second []any    // the answers of each model: a report or an error
		corrections   []any    // a brief or an error; the last one repeats
		calls         []string // the model calls of each delivery
		quarantined   bool
		history       []string // findings of an earlier revision of the source
		olderBuild    bool     // the second delivery resumes a checkpoint without the new field
		switchedOff   bool     // the review model is gone from the configuration at the second delivery
		attempts      int      // the attempt budget; 5 unless set
	}{
		"the correction settles it":                    {first: []any{disputed, accept}, corrections: []any{brief()}, calls: []string{"grounding grounding_repair grounding_recheck"}},
		"the corrected brief is disputed":              {first: []any{disputed, other}, second: []any{accept}, corrections: []any{brief(otherClaim)}, calls: []string{"grounding grounding_repair grounding_recheck grounding_review"}},
		"claim kept, second opinion accepts":           {first: []any{disputed}, second: []any{accept}, corrections: []any{brief(keptClaimSentence)}, calls: []string{asked}},
		"claim kept, second opinion confirms":          {first: []any{disputed, accept}, second: []any{confirmed}, corrections: []any{brief(keptClaimSentence)}, calls: []string{asked, "grounding_repair"}, quarantined: true},
		"claim kept that the second opinion named":     {first: []any{unusable, accept}, second: []any{disputed, accept}, corrections: []any{brief(keptClaimSentence)}, calls: []string{"grounding grounding_review grounding_repair"}, quarantined: true},
		"claim kept that it named a delivery ago":      {first: []any{disputed, other, accept}, second: []any{other, accept}, corrections: []any{brief(otherClaim)}, calls: []string{"grounding grounding_repair grounding_recheck grounding_review", "grounding_repair"}, quarantined: true},
		"claim kept, checkpoint of an older build":     {first: []any{disputed, other, accept}, second: []any{other, accept}, corrections: []any{brief(otherClaim)}, calls: []string{"grounding grounding_repair grounding_recheck grounding_review", "grounding_repair grounding_review"}, olderBuild: true},
		"claim kept, findings of an older source":      {first: []any{disputed}, second: []any{accept}, corrections: []any{brief(keptClaimSentence)}, calls: []string{asked}, history: []string{"content: an older finding"}},
		"claim kept, second opinion out of reach":      {first: []any{disputed, accept}, second: []any{outage, accept}, corrections: []any{brief(keptClaimSentence)}, calls: []string{asked, "grounding_review"}},
		"correction unusable, second opinion accepts":  {first: []any{disputed}, second: []any{accept}, corrections: []any{noBrief}, calls: []string{asked}},
		"correction unusable, second opinion confirms": {first: []any{disputed, accept}, second: []any{confirmed}, corrections: []any{noBrief}, calls: []string{asked, "grounding_repair"}, quarantined: true},
		"correction out of reach once":                 {first: []any{disputed, accept}, second: []any{confirmed}, corrections: []any{outage, brief()}, calls: []string{"grounding grounding_repair", "grounding_repair grounding_recheck"}},
		"correction out of reach to the end":           {first: []any{disputed}, second: []any{accept}, corrections: []any{outage}, calls: []string{"grounding grounding_repair", "grounding_repair grounding_review"}, attempts: 2},
		"claim kept, second opinion switched off":      {first: []any{disputed, accept}, second: []any{outage}, corrections: []any{brief(keptClaimSentence)}, calls: []string{asked, ""}, quarantined: true, switchedOff: true},
	} {
		t.Run(name, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			var calls []string
			corrections := tc.corrections
			model := func(answers []any) llm.Client {
				return referenceTestLLM{respond: func(ctx context.Context, _, _ string, _ *llm.Schema, out any) error {
					calls = append(calls, llm.CallMetadataFromContext(ctx).Stage)
					var answer any = accept
					if report, ok := out.(*groundingReport); ok {
						if len(answers) > 0 {
							answer, answers = answers[0], answers[1:]
						}
						if r, ok := answer.(groundingReport); ok {
							*report = r
							return nil
						}
						return answer.(error)
					}
					answer = corrections[0]
					corrections = corrections[min(1, len(corrections)-1):]
					if text, ok := answer.(string); ok {
						return structuredFromText(text, out)
					}
					return answer.(error)
				}}
			}
			p := New(Config{DB: db, LLMClient: model(tc.first), GroundingReviewLLMClient: model(tc.second), Logger: quietLogger(), MaxGroundingAttempts: cmp.Or(tc.attempts, 5), RetryBackoff: -1})
			item := scraper.RawItem{SourceID: "second-opinion:windows", Source: "research", URL: "https://vendor.example/windows", Title: "Windows path detection", Content: strings.Repeat("Windows process creation telemetry shows cmd.exe. ", 10), Enriched: true}
			key := p.processingInputKey(item)
			state := processingCandidate{Item: item, BriefYAML: brief(keptClaimSentence, otherClaim), Score: 5, Confidence: 1, AttemptID: "attempt-1", GroundingFindingPolicy: groundingFindingPolicyVersion, GroundingIssueHistory: tc.history}
			for delivery, want := range tc.calls {
				if delivery > 0 {
					state = retainedCandidate(t, p, item)
					if tc.olderBuild {
						state.GroundingReview = ""
					}
					if tc.switchedOff {
						p.grounding.reviewLLM = nil
					}
				}
				calls = nil
				if err := p.processCandidate(context.Background(), key, state); err != nil && !errors.Is(err, outage) {
					t.Fatal(err)
				}
				if got := strings.Join(calls, " "); got != want {
					t.Errorf("model calls of delivery %d:\n got %s\nwant %s", delivery+1, got, want)
				}
			}
			if reason, quarantined, err := db.PipelineQuarantineReason(item.SourceID); err != nil || quarantined != tc.quarantined {
				t.Errorf("quarantined = %v (%q, %v), want %v", quarantined, reason, err, tc.quarantined)
			}
			if summary, err := db.ProcessingSummary(time.Now().Add(-time.Hour)); err != nil || (summary.GroundingAccepted == 1) == tc.quarantined {
				t.Errorf("accepted = %d, want the opposite of quarantined (%v)", summary.GroundingAccepted, err)
			}
		})
	}
}

// Failure cases: a dispute of the first check is paid for twice; an answer that
// breaks the evidence contract, which leaves nothing to correct, holds the
// brief; such an answer buys two second opinions in a recheck.
func TestSecondOpinionIsAskedOnceAndOnlyWhenNeeded(t *testing.T) {
	const source = "CVE-2099-4001: Example Harbor versions 1.0 through 2.3 permit a configuration change."
	const dispute = `{"issues":[{"kind":"unsupported_claim","field":"content","brief_quote":"Example Harbor permits a configuration change.","reason":"Not stated."}]}`
	const broken = `{"issues":[{"kind":"material_omission","field":"content","subject":"Other Product","source_quote":"invented","reason":"Missing a fix."}]}`
	for name, tc := range map[string]struct {
		recheck         bool
		answer, opinion string
		opinions        int
	}{
		"first check disputes":               {false, dispute, `{"issues":[]}`, 0},
		"first check gives no usable answer": {false, broken, dispute, 1},
		"recheck disputes":                   {true, dispute, dispute, 1},
		"recheck gives no usable answer":     {true, broken, dispute, 1},
	} {
		t.Run(name, func(t *testing.T) {
			opinions := 0
			first := referenceTestLLM{respond: func(_ context.Context, _, _ string, _ *llm.Schema, out any) error {
				return llm.DecodeStructured(tc.answer, out)
			}}
			second := referenceTestLLM{respond: func(_ context.Context, _, _ string, _ *llm.Schema, out any) error {
				opinions++
				return llm.DecodeStructured(tc.opinion, out)
			}}
			checker := NewGroundingChecker(first).WithReviewClient(second).WithLogger(quietLogger())
			check := checker.Check
			if tc.recheck {
				check = checker.Recheck
			}
			result, err := check(context.Background(), "Example Harbor", source, syntheticIncompleteBrief)
			if err != nil || result == nil || result.Grounded || opinions != tc.opinions {
				t.Fatalf("result = %+v, err = %v, second opinions = %d; want a dispute and %d", result, err, opinions, tc.opinions)
			}
		})
	}
}

// Failure case: a later check of an accepted brief, for example after a merge,
// goes straight to the expensive model.
func TestAcceptedBriefOwesNoSecondOpinion(t *testing.T) {
	state := processingCandidate{GroundingReview: reviewDue}
	state.groundingPassed("title: accepted")
	if state.GroundingReview != "" {
		t.Fatalf("second opinion still %q after the brief was accepted", state.GroundingReview)
	}
}
