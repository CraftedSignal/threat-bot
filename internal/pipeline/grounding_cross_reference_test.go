package pipeline

import (
	"context"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
)

func TestGroundingHandlesExplicitCrossReferencesWithoutSuppressingFindings(t *testing.T) {
	source := "CVE-2099-1001 allows the login right. CVE-2099-1002 grants the same login right through another handler."
	brief := "title: Vendor notice\ncontent: CVE-2099-1002 grants the login right.\n"
	for _, tc := range []struct {
		name, response string
		grounded       bool
	}{
		{"supported", `{"issues":[]}`, true},
		{"unsupported", `{"issues":[{"kind":"unsupported_claim","field":"content","brief_quote":"grants the login right","reason":"The source does not establish this claim."}]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := referenceTestLLM{respond: func(_ context.Context, prompt, _ string, _ *llm.Schema, out any) error {
				calls++
				if !strings.Contains(prompt, "Resolve an unambiguous cross-reference using its surrounding source context") {
					t.Error("grounding does not instruct the model to resolve explicit cross-references")
				}
				if !strings.Contains(prompt, source) {
					t.Error("grounding lost the surrounding source context")
				}
				return llm.DecodeStructured(tc.response, out)
			}}
			result, err := NewGroundingChecker(client).Check(context.Background(), "Vendor notice", source, brief)
			if err != nil || result.Grounded != tc.grounded || calls != 1 {
				t.Fatalf("result=%+v err=%v calls=%d", result, err, calls)
			}
		})
	}
}
