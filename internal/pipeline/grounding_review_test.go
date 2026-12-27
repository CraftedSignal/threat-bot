package pipeline

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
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
			result, err := checker.Check(context.Background(), "Example Harbor", source, brief)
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
