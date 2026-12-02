package pipeline

import (
	"fmt"
	"strings"
)

// sourceRatingAlreadyPresent handles a narrowly identified checker failure:
// it claims the rating in a BSI-style title is absent even though the brief
// already contains the same rating. This is not a general omission filter.
// Any additional concern, conflicting rating or less specific reason keeps
// the original finding and its publication gate.
func sourceRatingAlreadyPresent(issue groundingIssue, title, brief string) bool {
	if issue.Field != "severity" && issue.Field != "affected_products" {
		return false
	}
	if strings.TrimSpace(issue.SourceQuote) != strings.TrimSpace(title) {
		return false
	}
	matches := certBundRating.FindAllStringSubmatch(title, -1)
	if len(matches) != 1 {
		return false
	}
	label := strings.ToLower(matches[0][1])
	rating := certBundSeverity[label]
	if rating == "" || !strings.EqualFold(strings.TrimSpace(stringFromAny(parseBriefFrontmatter(brief)["severity"])), rating) {
		return false
	}
	reason := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(issue.Reason)), ".")
	return reason == fmt.Sprintf("the source explicitly classifies the vulnerability as '%s' (%s), but this information is missing from the brief", label, rating) ||
		reason == fmt.Sprintf("the severity level '%s' (%s) is explicitly provided in the source but is missing from the brief", label, rating)
}
