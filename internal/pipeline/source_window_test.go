package pipeline

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// A vendor write-up gives its commands in the middle and its indicators at the
// end. The step that lists the facts, the step that writes the brief and the
// step that checks it must all see them: a fact that only the writer has seen
// is disputed by the check, and one that nobody has seen gets no rule.
func TestEveryStepReadsTheWholeArticle(t *testing.T) {
	const command, indicator = `rundll32.exe C:\ProgramData\x.dll,Start`, "update-check[.]test"
	filler := func(n int) string { return strings.Repeat("Background on the intrusion. ", n/29) }
	for _, tc := range []struct {
		name, article string
		want          []string
	}{
		{"long write-up", filler(20000) + command + filler(12000) + "\nIndicators of compromise\n" + indicator, []string{command, indicator}},
		{"longer than any step reads", filler(20000) + command + filler(60000) + "\nIndicators of compromise\n" + indicator + "\n" + filler(1000), []string{command, indicator}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := scraper.RawItem{SourceID: "rss:1", Source: "vendor", Title: "Intrusion", URL: "https://example.com/a", Content: tc.article}
			prompts := map[string]string{"extraction": extractionRequest(item).Prompt}
			stop := errors.New("prompt recorded")
			step := ""
			client := referenceTestLLM{respond: func(_ context.Context, prompt, _ string, _ *llm.Schema, _ any) error {
				prompts[step] = prompt
				return stop
			}}
			// The check receives the verified CVE records in front of the article.
			records := strings.Repeat("x", maxCNAEvidenceBytes)
			checked := records + "\nOriginal source:\n" + (&Pipeline{}).groundingEvidence(item, nil, "title: Intrusion\n")
			step = "writing"
			if _, err := NewBriefAssembler(client).assemble(context.Background(), item, nil, briefWriting{Evidence: records}); !errors.Is(err, stop) {
				t.Fatal(err)
			}
			checker := NewGroundingChecker(client)
			step = "check"
			if _, err := checker.Check(context.Background(), item.Title, checked, "title: Intrusion\n"); !errors.Is(err, stop) {
				t.Fatal(err)
			}
			step = "correction"
			if _, err := checker.repair(context.Background(), item.Title, checked, "title: Intrusion\n", []string{"x"}, ""); !errors.Is(err, stop) {
				t.Fatal(err)
			}
			for _, step := range []string{"extraction", "writing", "check", "correction"} {
				for _, want := range tc.want {
					if !strings.Contains(prompts[step], want) {
						t.Errorf("%s does not see %q (prompt of %d characters)", step, want, len(prompts[step]))
					}
				}
			}
			for step, prompt := range prompts {
				if len(prompt) > 100000 {
					t.Errorf("%s has an unbounded prompt: %d characters", step, len(prompt))
				}
			}
		})
	}
}
