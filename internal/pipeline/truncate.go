package pipeline

import (
	"regexp"
	"unicode/utf8"

	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// truncateUTF8 returns a prefix of s no longer than maxBytes, without
// splitting a UTF-8 encoded rune. The limit is in bytes to match prompt caps.
func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

// iocSectionRe matches common IOC table/section headers in threat reports.
var iocSectionRe = regexp.MustCompile(`(?im)^#{0,4}\s*(?:indicators?\s*of\s*compromise|iocs?|appendix|hashes|domains|ip\s*addresses|c2\s*infrastructure|network\s*indicators)`)

// maxArticleLen is how much of a source the models read: whole vendor
// write-ups, which give commands in the middle and indicators at the end.
const maxArticleLen = 40000

// maxSourceLen adds room for the title, the verified CVE records and the
// advisory data that a fact check receives with the article.
const maxSourceLen = maxArticleLen + maxCNAEvidenceBytes + 4096

// modelArticle is the part of a source that every model step reads. The steps
// must agree on it: the fact check disputes what only the writer has seen.
func modelArticle(item scraper.RawItem) string {
	return smartTruncate(item.ModelContent(), maxArticleLen)
}

// smartTruncate truncates content to maxLen while preserving IOC sections. If
// an IOC section begins where the content would be cut off, or later, it keeps
// the head and that section and leaves out the narrative between them.
func smartTruncate(content string, maxLen int) string {
	if len(content) <= maxLen {
		return content
	}
	const separator = "\n\n[... content truncated ...]\n\n"
	tailBudget := max(3000, maxLen/4)
	headBudget := max(1000, maxLen-tailBudget-50)
	if headBudget >= len(content) {
		return truncateUTF8(content, maxLen)
	}
	head := truncateUTF8(content, headBudget)
	loc := iocSectionRe.FindStringIndex(content[len(head):])
	if loc == nil {
		return truncateUTF8(content, maxLen)
	}
	return head + separator + truncateUTF8(content[len(head)+loc[0]:], tailBudget)
}
