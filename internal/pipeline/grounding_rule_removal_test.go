package pipeline

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

const twoRuleBrief = `title: Loader on Harbor servers
summary: Attackers ran a loader.
rules:
  - title: Loader Started by Harbor
    description: Detects the Harbor service starting the loader.
    logsource: {category: process_creation, product: linux}
    detection: {selection: {ParentImage|endswith: /harbor, Image|endswith: /loader}, condition: selection}
    level: high
    tests: {positive: [{name: loader, data: [{Image: /tmp/loader, User: alice}]}]}
    handoff: {detection_confidence: high}
  - title: Role Assigned in the Console
    description: Detects a role assigned outside the change window.
    logsource: {category: webserver}
    detection: {selection: {cs-uri-stem: /roles}, condition: selection}
`

// A correction rewrites the brief without its rules. Failure cases: a disputed
// rule stays, so that the brief fails every check until it is given up; a rule
// nobody disputed goes with it; another finding of the same check is lost; a
// sound rule goes because its condition is written in another way than the
// source has it.
func TestDisputedRulesAreRemovedInCode(t *testing.T) {
	summary := GroundingFinding{Kind: groundingKindUnsupported, Field: "summary", Issue: "summary: the source names no attackers"}
	finding := func(kind, field, quote string) GroundingFinding {
		return GroundingFinding{Kind: kind, Field: field, BriefQuote: quote, Issue: field + ": the source says otherwise"}
	}
	const first, second = "Loader Started by Harbor", "Role Assigned in the Console"
	for name, tc := range map[string]struct {
		findings []GroundingFinding
		saved    []string // issues an earlier visit saved, without findings
		kept     []string
		rest     []string
	}{
		"by position":     {[]GroundingFinding{finding(groundingKindUnsupported, "rules[1].logsource", "")}, nil, []string{first}, nil},
		"by quote":        {[]GroundingFinding{finding(groundingKindUnsupported, "rules", "Detects the Harbor service starting the loader.")}, nil, []string{second}, nil},
		"unclear":         {[]GroundingFinding{finding(groundingKindUnsupported, "rules.detection", "")}, nil, nil, nil},
		"beyond the list": {[]GroundingFinding{finding(groundingKindUnsupported, "rules[7]", "")}, nil, nil, nil},
		"saved issue":     {nil, []string{"rules[1].title: the source names no role"}, []string{first}, nil},
		"incomplete rule": {[]GroundingFinding{finding(groundingKindMaterialOmission, "rules[0].description", "")}, nil, []string{first, second}, nil},
		"condition only":  {[]GroundingFinding{finding(groundingKindUnsupported, "rules", "condition: selection\n")}, nil, []string{first, second}, nil},
		"condition too":   {[]GroundingFinding{finding(groundingKindUnsupported, "rules[1]", "condition: selection\nselection:\n  cs-uri-stem: /roles")}, nil, []string{first}, nil},
		"with another":    {[]GroundingFinding{summary, finding(groundingKindUnsupported, "rules[0].title", "")}, nil, []string{second}, []string{summary.Issue}},
		"another only":    {[]GroundingFinding{summary}, nil, []string{first, second}, []string{summary.Issue}},
	} {
		t.Run(name, func(t *testing.T) {
			result := &GroundingResult{Issues: tc.saved, Findings: tc.findings}
			for _, f := range tc.findings {
				result.Issues = append(result.Issues, f.Issue)
			}
			state := processingCandidate{BriefYAML: twoRuleBrief}
			rest, _ := (&Pipeline{}).settleDisputedRules(&state, result)
			var kept []string
			for _, first := range []string{first, second} {
				if strings.Contains(state.BriefYAML, first) {
					kept = append(kept, first)
				}
			}
			if !slices.Equal(kept, tc.kept) || !slices.Equal(rest.Issues, tc.rest) || rest.Grounded != (len(tc.rest) == 0) || len(rest.Findings) != len(tc.rest) {
				t.Errorf("rules left %q, want %q; findings left %+v, want %q", kept, tc.kept, rest, tc.rest)
			}
		})
	}
}

// Failure cases: a brief whose rule is disputed is corrected for it, which
// cannot succeed; the draft still has the rule.
func TestBriefIsSavedWithoutItsDisputedRule(t *testing.T) {
	// The named actor keeps the brief worth publishing without a rule.
	brief := secondRoundBrief + "threat_actor: APT29\n"
	rule := groundingIssue{Kind: groundingKindUnsupported, Field: "rules[0].logsource", Reason: "This log does not record it."}
	content := groundingIssue{Kind: groundingKindUnsupported, Field: "content", Reason: "The source does not say so."}
	for name, tc := range map[string]struct {
		reports []groundingReport
		stages  string
	}{
		"rule only":            {[]groundingReport{{Issues: []groundingIssue{rule}}}, "grounding"},
		"rule and text":        {[]groundingReport{{Issues: []groundingIssue{rule, content}}}, "grounding grounding_repair grounding_recheck"},
		"after the correction": {[]groundingReport{{Issues: []groundingIssue{content}}, {Issues: []groundingIssue{rule}}}, "grounding grounding_repair grounding_recheck"},
	} {
		t.Run(name, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			client := &contractStageLLM{t: t, reports: tc.reports, repair: strings.Replace(brief, "telemetry for the binary path described by the source", "telemetry", 1)}
			p := New(Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 5})
			item := scraper.RawItem{SourceID: "research:disputed-rule", Source: "research", URL: "https://vendor.example/windows", Title: "Windows path detection", Content: strings.Repeat("Windows process creation telemetry shows the path. ", 20), Enriched: true}
			if err := p.processCandidate(context.Background(), p.processingInputKey(item), processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1, AttemptID: "attempt-1"}); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(client.stages, " "); got != tc.stages {
				t.Errorf("requests = %s, want %s", got, tc.stages)
			}
			var drafts []string
			for draft, err := range db.DraftsWithStatus(storage.StatusPending) {
				if err != nil {
					t.Fatal(err)
				}
				drafts = append(drafts, draft.BriefYAML)
			}
			if len(drafts) != 1 || strings.Contains(drafts[0], "Detect Windows Binary") {
				t.Errorf("drafts = %q", drafts)
			}
		})
	}
}

// The checker reads what a rule claims. Its sample events are made up, and it
// took them for claims about the source.
func TestCheckerReadsWhatARuleClaims(t *testing.T) {
	view := groundingView(twoRuleBrief, "")
	for _, want := range []string{"Detects the Harbor service starting the loader.", "process_creation", "/harbor"} {
		if !strings.Contains(view, want) {
			t.Errorf("the checker does not see %q", want)
		}
	}
	for _, hidden := range []string{"alice", "handoff", "level"} {
		if strings.Contains(view, hidden) {
			t.Errorf("the checker sees %q", hidden)
		}
	}
}
