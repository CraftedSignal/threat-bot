package pipeline

import "strings"

// titleRatingAlreadyInBrief reports whether a material omission asks for the
// CERT-Bund rating the brief's severity already carries: the finding is on the
// severity field, the passage it cites states the one rating the advisory
// title states, and the brief shows that rating. The pipeline owns that label,
// so no repair can change it and the finding could only end in quarantine.
//
// The finding is identified by its field and its cited evidence, never by the
// wording of its reason. A finding on any other field, one that cites another
// passage, and a brief with a different or hidden label keep their gate.
func titleRatingAlreadyInBrief(issue groundingIssue, title, brief string) bool {
	if !strings.EqualFold(strings.TrimSpace(issue.Field), "severity") {
		return false
	}
	rating := soleCertBundRating(title)
	if rating == "" || soleCertBundRating(issue.SourceQuote) != rating {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(stringFromAny(parseBriefFrontmatter(brief)["severity"])), rating)
}
