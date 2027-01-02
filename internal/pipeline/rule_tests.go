package pipeline

import (
	"slices"

	"github.com/craftedsignal/threat-bot/internal/sigma"
)

// ruleProblems returns why a rule cannot be used, either because it is not
// valid Sigma or because it fails its own tests, and what the parser warns
// about.
func ruleProblems(rule map[string]any) (problems, warnings []string) {
	detection, _ := rule["detection"].(map[string]any)
	if problems, warnings = sigma.CheckDetection(detection); len(problems) == 0 {
		problems = failedRuleTests(rule)
	}
	return problems, warnings
}

// failedRuleTests runs a brief's rule against the events of its own tests and
// reports every test whose outcome is not the one it states.
func failedRuleTests(rule map[string]any) []string {
	detection, _ := rule["detection"].(map[string]any)
	tests, _ := rule["tests"].(map[string]any)
	return sigma.FailedTests(detection, ruleTestCases(tests["positive"]), ruleTestCases(tests["negative"]))
}

// isTested reports a rule with an event that it must match and one that it must
// not.
func isTested(rule any) bool {
	doc, _ := rule.(map[string]any)
	tests, _ := doc["tests"].(map[string]any)
	hasEvent := func(test sigma.TestCase) bool { return len(test.Events) > 0 }
	return slices.ContainsFunc(ruleTestCases(tests["positive"]), hasEvent) && slices.ContainsFunc(ruleTestCases(tests["negative"]), hasEvent)
}

func ruleTestCases(v any) []sigma.TestCase {
	cases, _ := v.([]any)
	out := make([]sigma.TestCase, 0, len(cases))
	for _, item := range cases {
		c, ok := item.(map[string]any)
		if !ok {
			continue
		}
		test := sigma.TestCase{}
		test.Name, _ = c["name"].(string)
		events, _ := c["data"].([]any)
		for _, e := range events {
			if event, ok := e.(map[string]any); ok {
				test.Events = append(test.Events, event)
			}
		}
		out = append(out, test)
	}
	return out
}
