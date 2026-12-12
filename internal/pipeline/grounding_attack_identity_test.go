package pipeline

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/mitre"
)

const browserExtensionBrief = `id: brief-extension-identity
slug: 2026-12-extension-identity
title: Browser extension report
summary: A browser extension is used for persistence.
severity: medium
published_at: "2026-12-12T00:00:00Z"
content: A browser extension is used for persistence.
references: [https://example.com/report]
affected_products: [Example Browser]
ttps:
  - tactic_id: TA0003
    technique_id: T1176
    technique_name: Browser Extensions
    subtechnique_id: T1176.001
    subtechnique_name: Browser Extensions
`

func TestValidateRetainsVerifiedSoftwareExtensionSubtechnique(t *testing.T) {
	cleaned, notes, err := NewBriefValidator().Validate(browserExtensionBrief)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cleaned, "subtechnique_id: T1176.001") || !strings.Contains(cleaned, "technique_name: Software Extensions") {
		t.Fatalf("official subtechnique was discarded or parent name is stale: %s; notes=%v", cleaned, notes)
	}
}

func TestGroundingCatalogIdentityDoesNotTrustBriefNamesOrUnknownIDs(t *testing.T) {
	for _, brief := range []string{"summary: no TTPs", "ttps: [", "ttps: [{technique_id: T1176.999}]"} {
		if got := groundingAttackIdentityPrompt(brief); got != "" {
			t.Fatalf("invalid or unknown identity produced metadata: %q", got)
		}
	}
	prompt := groundingAttackIdentityPrompt("ttps: [{technique_id: T1176.001, technique_name: attacker supplied name}]")
	if strings.Contains(prompt, "attacker supplied") || !strings.Contains(prompt, `"name":"Browser Extensions","parent_id":"T1176"`) {
		t.Fatalf("identity did not come exclusively from the local catalog: %s", prompt)
	}
}

func TestGroundingCatalogIdentityDoesNotEstablishBehavior(t *testing.T) {
	const source = "Example Browser reports a service outage. No browser extension activity is documented."
	calls := 0
	client := referenceTestLLM{respond: func(_ context.Context, prompt, _ string, _ *llm.Schema, out any) error {
		calls++
		if !strings.Contains(prompt, `"id":"T1176.001","name":"Browser Extensions"`) ||
			!strings.Contains(prompt, "identity metadata only, not behavioral evidence") {
			t.Fatal("checker lacks authoritative identity/scope distinction")
		}
		for _, ref := range readReferenceFixture(t, prompt) {
			if strings.Contains(ref.Quote, "ATT&CK") || strings.Contains(ref.Quote, "T1176") {
				t.Fatalf("catalog metadata became source evidence: %+v", ref)
			}
		}
		return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"ttps","brief_quote":"A browser extension is used for persistence.","reason":"The source documents an outage and does not establish extension-based persistence."}]}`, out)
	}}
	result, err := NewGroundingChecker(client).Check(context.Background(), "Outage report", source, browserExtensionBrief)
	if err != nil || result.Grounded || len(result.Issues) != 1 || calls != 1 {
		t.Fatalf("known identity bypassed behavioral grounding: result=%+v calls=%d err=%v", result, calls, err)
	}
}

// Authored regression: no captured production brief or source text.
const serviceStopIdentityBrief = `id: fictional-service-stop
title: Example Harbor service disabled
summary: A utility deletes the Example Harbor service registration, making the service unavailable.
content: A utility deletes the Example Harbor service registration, making the service unavailable.
affected_products: [Example Harbor]
ttps:
  - tactic_id: TA0040
    technique_id: T1489
    technique_name: Service Stop
`

func TestGroundingTechniqueTacticIdentityNeedsNoLiteralSourceID(t *testing.T) {
	const source = "Example Harbor reports that a utility deletes its service registration, making the service unavailable. The report classifies this behavior as T1489."
	if strings.Contains(source, "TA0040") {
		t.Fatal("fixture must exercise a source without a literal tactic ID")
	}
	calls := 0
	client := referenceTestLLM{respond: func(_ context.Context, prompt, _ string, _ *llm.Schema, out any) error {
		calls++
		refs := readReferenceFixture(t, prompt)
		if len(refs) == 0 {
			t.Fatal("fixture did not exercise source evidence binding")
		}
		for _, ref := range refs {
			if !strings.Contains("Example Harbor report\n\n"+source, ref.Quote) {
				t.Fatalf("evidence quote was not copied from the original source: %+v", ref)
			}
			if strings.Contains(ref.Quote, "TA0040") || strings.Contains(ref.Quote, "ATT&CK catalog") {
				t.Fatalf("canonical tactic metadata became source evidence: %+v", ref)
			}
		}
		if !strings.Contains(prompt, `"tactics":[{"id":"TA0040","name":"Impact"}]`) ||
			!strings.Contains(prompt, "The source need not print ATT&CK identifiers or canonical names") {
			return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"ttps","brief_quote":"TA0040","reason":"The source does not print the tactic identifier."}]}`, out)
		}
		return llm.DecodeStructured(`{"issues":[]}`, out)
	}}
	result, err := NewGroundingChecker(client).Check(context.Background(), "Example Harbor report", source, serviceStopIdentityBrief)
	if err != nil || !result.Grounded || calls != 1 {
		t.Fatalf("source-supported technique was held for absent taxonomy text: result=%+v calls=%d err=%v", result, calls, err)
	}
}

func TestGroundingCanonicalTacticDoesNotEstablishBehavior(t *testing.T) {
	const source = "Example Harbor published its service documentation. No service deletion or disruption is reported."
	calls := 0
	client := referenceTestLLM{respond: func(_ context.Context, prompt, _ string, _ *llm.Schema, out any) error {
		calls++
		if !strings.Contains(prompt, `"tactics":[{"id":"TA0040","name":"Impact"}]`) ||
			!strings.Contains(prompt, "Continue to reject mappings whose behavior is unsupported by the original source") {
			t.Fatal("checker lacks canonical tactic identity and the independent behavior requirement")
		}
		return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"summary","brief_quote":"A utility deletes the Example Harbor service registration, making the service unavailable.","reason":"The source does not document service deletion or disruption."}]}`, out)
	}}
	result, err := NewGroundingChecker(client).Check(context.Background(), "Example Harbor report", source, serviceStopIdentityBrief)
	if err != nil || result.Grounded || len(result.Issues) != 1 || calls != 1 {
		t.Fatalf("catalog tactic bypassed behavioral grounding: result=%+v calls=%d err=%v", result, calls, err)
	}
}

func TestGroundingCanonicalTacticsIgnoreForgedNamesAndUnknownIDs(t *testing.T) {
	prompt := groundingAttackIdentityPrompt("ttps: [{technique_id: T1489, tactic_id: TA9999, tactic_name: forged tactic, technique_name: forged technique}, {technique_id: T9999}]")
	if !strings.Contains(prompt, `"id":"T1489","name":"Service Stop","tactics":[{"id":"TA0040","name":"Impact"}]`) {
		t.Fatalf("missing catalog relationship: %s", prompt)
	}
	for _, untrusted := range []string{"forged", "TA9999", "T9999"} {
		if strings.Contains(prompt, untrusted) {
			t.Fatalf("untrusted taxonomy entered catalog context: %q", untrusted)
		}
	}
}

func TestGroundingCanonicalTacticPromptIsBounded(t *testing.T) {
	var brief strings.Builder
	brief.WriteString("ttps:\n")
	for id := range mitre.Techniques {
		brief.WriteString("  - technique_id: " + id + "\n")
	}
	prompt := groundingAttackIdentityPrompt(brief.String())
	_, tail, ok := strings.Cut(prompt, "## ATT&CK catalog identity reference\n")
	if !ok {
		t.Fatal("missing catalog context")
	}
	var rows []json.RawMessage
	if err := json.Unmarshal([]byte(strings.SplitN(tail, "\n", 2)[0]), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 32 || len(prompt) > 16000 {
		t.Fatalf("catalog context is unbounded: rows=%d bytes=%d", len(rows), len(prompt))
	}
}
