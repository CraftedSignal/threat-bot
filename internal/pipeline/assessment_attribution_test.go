package pipeline

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// Failure: the writer/repair receives the contradictory facts but only the
// checker knows how to handle them, so repair flips authentication each round.
// Observe the actual provider boundaries without making a paid model request.
func TestAssessmentAttributionReachesEveryWritingBoundary(t *testing.T) {
	for _, source := range []string{"nvd", "oss-security"} {
		t.Run(source, func(t *testing.T) {
			item := scraper.RawItem{Source: source, Title: "CVE-2099-8001: Authenticated server flaw", Content: "Unauthenticated attackers can trigger the vulnerability.", Metadata: map[string]string{"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}}
			stop := errors.New("captured request")
			var written []string
			client := referenceTestLLM{respond: func(_ context.Context, prompt, system string, _ *llm.Schema, _ any) error {
				written = append(written, prompt+"\n"+system)
				return stop
			}}
			_, _ = NewBriefAssembler(client).Assemble(context.Background(), item, nil, nil)
			_, _ = NewGroundingChecker(client).repair(context.Background(), item.Title, groundingSource(item), "content: Unauthenticated attackers can trigger the vulnerability.\n", []string{"The vector requires low privileges."}, repairGuidance(item))
			if len(written) != 2 {
				t.Fatalf("expected generation and repair requests, got %d", len(written))
			}
			for i, request := range written {
				if !strings.Contains(request, "RECORD ASSESSMENT ATTRIBUTION:") || !strings.Contains(request, "Attribute each conflicting prerequisite") || !strings.Contains(request, "unresolved") {
					t.Errorf("writing boundary %d lacks source-attribution policy", i)
				}
			}
		})
	}
}
