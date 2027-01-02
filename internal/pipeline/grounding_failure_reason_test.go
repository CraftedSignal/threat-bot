package pipeline

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/scraper"
)

func TestEvidenceContractFailureReasonCodes(t *testing.T) {
	const sentinel = "PRIVATE_MODEL_OUTPUT_SENTINEL"
	cases := []struct {
		name, brief, answer, reason string
		calls                       int
	}{
		{"no target", "title: unrelated\n", "", "no_eligible_target", 1},
		{"wrong count", syntheticIncompleteBrief, `{"evidence":[]}`, "correction_count_mismatch", 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := &evidenceRepairLLM{report: groundingReport{Issues: []groundingIssue{{Kind: groundingKindMaterialOmission, Field: "content", Subject: "Example Harbor", SourceQuote: sentinel, Reason: sentinel}}}, answer: tc.answer}
			result, err := NewGroundingChecker(client).WithLogger(quietLogger()).Check(context.Background(), "Example Harbor", syntheticCompletenessSource, tc.brief)
			var failure *omissionEvidenceContractError
			if result != nil || !errors.As(err, &failure) || client.calls != tc.calls {
				t.Fatalf("unexpected result=%+v err=%v calls=%d", result, err, client.calls)
			}
			if got := failure.ReasonCode(); got != tc.reason {
				t.Fatalf("reason=%q want %q", got, tc.reason)
			}
			if strings.Contains(failure.ReasonCode(), sentinel) {
				t.Fatal("model text leaked into reason")
			}
			db := mustOpenTestDB(t)
			defer db.Close()
			var logs bytes.Buffer
			p := New(Config{DB: db, Logger: slog.New(slog.NewJSONHandler(&logs, nil))})
			p.cveVerifier = nil
			state := processingCandidate{Item: scraper.RawItem{SourceID: "test:1", Source: "test", Content: sentinel}, BriefYAML: tc.brief}
			if err := p.holdGroundingContractFailure("test-key", &state, failure); err == nil {
				t.Fatal("failure did not retain hold")
			}
			if !strings.Contains(logs.String(), `"failure_reason":"`+tc.reason+`"`) || strings.Contains(logs.String(), sentinel) {
				t.Fatalf("unsafe or missing reason in logs: %s", logs.String())
			}
			if seen, err := db.HasSeen(state.Item.SourceID); err != nil || seen {
				t.Fatalf("held item was consumed: seen=%v err=%v", seen, err)
			}
		})
	}
}

// The log says why an omission counts as unproven.
func TestOmissionWithoutEvidenceLogsItsReasonCode(t *testing.T) {
	const quoted = "not in the source"
	for _, tc := range []struct {
		name, brief, answer, reason string
		calls                       int
	}{
		{"changed target", strings.Replace(syntheticIncompleteBrief, "affected_products: [Example Harbor]", "affected_products: [Example Harbor, OtherPlugin]", 1), `{"evidence":[{"subject":"OtherPlugin","binding":"__quote__","source_quote":"` + quoted + `"}]}`, "target_changed", 2},
		{"legacy changed target", strings.Replace(syntheticIncompleteBrief, "affected_products: [Example Harbor]", "affected_products: [Example Harbor, OtherPlugin]", 1), `{"evidence":[{"subject":"OtherPlugin","source_quote":"` + quoted + `"}]}`, "target_changed", 2},
		{"invalid binding", syntheticIncompleteBrief, `{"evidence":[{"subject":"Example Harbor","binding":"not-json-` + quoted + `"}]}`, "invalid_binding", 2},
		{"unscoped binding", syntheticIncompleteBrief, `{"evidence":[{"subject":"Example Harbor","binding":"[\"Example Harbor\",\"src-invented\"]"}]}`, "reference_outside_target", 2},
		{"invalid quote", syntheticIncompleteBrief, `{"evidence":[{"subject":"Example Harbor","binding":"__quote__","source_quote":"` + quoted + `"}]}`, "invalid_corrected_evidence", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &evidenceRepairLLM{report: groundingReport{Issues: []groundingIssue{{Kind: groundingKindMaterialOmission, Field: "content", Subject: "Example Harbor", SourceQuote: quoted, Reason: "Missing the fixed release."}}}, answer: tc.answer}
			var logs bytes.Buffer
			result, err := NewGroundingChecker(client).WithLogger(slog.New(slog.NewJSONHandler(&logs, nil))).Check(context.Background(), "Example Harbor", syntheticCompletenessSource, tc.brief)
			if err != nil || len(result.Issues) != 0 || len(result.Unproven) != 1 || client.calls != tc.calls {
				t.Fatalf("unexpected result=%+v err=%v calls=%d", result, err, client.calls)
			}
			if !strings.Contains(logs.String(), `"failure":"`+tc.reason+`"`) {
				t.Fatalf("missing reason %q in the log: %s", tc.reason, logs.String())
			}
		})
	}
}

func TestEvidenceContractHoldLogsOnlySafeReason(t *testing.T) {
	const sentinel = "PRIVATE_MODEL_OUTPUT_SENTINEL"
	db := mustOpenTestDB(t)
	defer db.Close()
	var logs bytes.Buffer
	p := New(Config{DB: db, Logger: slog.New(slog.NewJSONHandler(&logs, nil))})
	p.cveVerifier = nil
	state := processingCandidate{Item: scraper.RawItem{SourceID: "test:1", Source: "test", Content: "evidence"}, BriefYAML: "title: fixture\n"}
	failure := &omissionEvidenceContractError{Detail: sentinel, Reason: sentinel}
	if err := p.holdGroundingContractFailure("test-key", &state, failure); err == nil {
		t.Fatal("failure did not retain hold")
	}
	if !strings.Contains(logs.String(), `"failure_reason":"unknown"`) || strings.Contains(logs.String(), sentinel) {
		t.Fatalf("unsafe or missing reason in logs: %s", logs.String())
	}
	if state.GroundingFailure == nil {
		t.Fatal("hold lost")
	}
	if seen, err := db.HasSeen(state.Item.SourceID); err != nil || seen {
		t.Fatalf("held item was consumed: seen=%v err=%v", seen, err)
	}
}
