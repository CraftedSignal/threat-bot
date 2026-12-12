package pipeline

import (
	"context"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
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
