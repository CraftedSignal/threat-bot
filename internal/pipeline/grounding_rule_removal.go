package pipeline

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// settleDisputedRules removes the rules a check disputes. It returns what the
// check says about the rest of the brief, and the titles of the removed rules.
// A correction rewrites a brief without its rules, so it cannot mend one, and a
// brief is complete without them. A rule that leaves out something the source
// says stays as it is, and so does one of which only the condition is disputed:
// it combines the selections of the rule and states nothing about the source.
func (p *Pipeline) settleDisputedRules(state *processingCandidate, result *GroundingResult) (*GroundingResult, []string) {
	rest := *result
	rest.Issues, rest.Findings = nil, nil
	var disputes []GroundingFinding
	for _, issue := range result.Issues {
		// An issue saved by an earlier visit can be without its finding.
		finding := GroundingFinding{Kind: groundingKindUnsupported, Issue: issue}
		at := slices.IndexFunc(result.Findings, func(f GroundingFinding) bool { return f.Issue == issue })
		if at >= 0 {
			finding = result.Findings[at]
		}
		switch field, _, _ := strings.Cut(issue, ":"); {
		case groundingFieldHead(field) != "rules":
			rest.Issues = append(rest.Issues, issue)
			if at >= 0 {
				rest.Findings = append(rest.Findings, finding)
			}
		case finding.Kind == groundingKindUnsupported && !conditionOnly.MatchString(finding.BriefQuote):
			disputes = append(disputes, finding)
		}
	}
	if len(rest.Issues) == len(result.Issues) {
		return result, nil
	}
	rest.Grounded = len(rest.Issues) == 0
	removed, _ := p.settleUnsupportedList(state, &GroundingResult{Findings: disputes}, removeDisputedRules)
	return &rest, removed
}

// removeDisputedRules deletes the rule each finding is about: the one at the
// position it names, or the one that holds its quote. A finding that singles
// out no rule is about all of them.
func removeDisputedRules(briefYAML string, result *GroundingResult) (string, []string, bool) {
	var titles []string
	trimmed, _, ok := removeGroundingListEntries(briefYAML, "rules", func(_, list *yaml.Node) (map[int]bool, bool) {
		rules := make([]any, len(list.Content))
		for i, node := range list.Content {
			if err := node.Decode(&rules[i]); err != nil {
				return nil, false
			}
		}
		flagged := map[int]bool{}
		for _, finding := range result.Findings {
			for _, i := range disputedRules(rules, finding) {
				flagged[i] = true
			}
		}
		for i, rule := range rules {
			if entry, ok := asStringMap(rule); ok && flagged[i] {
				titles = append(titles, fmt.Sprint(entry["title"]))
			}
		}
		return flagged, true
	})
	return trimmed, titles, ok
}

var conditionOnly = regexp.MustCompile(`^\s*condition:[^\n]*\s*$`)

var rulePosition = regexp.MustCompile(`^rules\[(\d+)\]`)

func disputedRules(rules []any, finding GroundingFinding) []int {
	if m := rulePosition.FindStringSubmatch(finding.Issue); m != nil {
		if i, err := strconv.Atoi(m[1]); err == nil && i < len(rules) {
			return []int{i}
		}
	} else if named := ttpEntriesHoldingQuote(rules, finding.BriefQuote); named != nil {
		return named
	}
	all := make([]int, len(rules))
	for i := range all {
		all[i] = i
	}
	return all
}
