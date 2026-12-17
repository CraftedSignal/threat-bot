package pipeline

import (
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// OperatorContentIndexEntries builds the duplicate-detection rows for a brief
// an operator imported by hand. It reuses contentIndexEntries with a nil
// extraction, which that function supports (fingerprints and claim key stay
// empty; the product fingerprint comes from the brief YAML), so later pipeline
// runs find the imported brief by CVE, title, source URL and product.
func OperatorContentIndexEntries(draftID, source, sourceID, title, url string, publishedAt time.Time, cves []string, briefYAML string) []storage.ContentIndexEntry {
	upper := make([]string, 0, len(cves))
	for _, cve := range cves {
		upper = append(upper, strings.ToUpper(strings.TrimSpace(cve)))
	}
	item := scraper.RawItem{SourceID: sourceID, Source: source, Title: title, URL: url, PublishedAt: publishedAt}
	return contentIndexEntries(draftID, item, upper, nil, briefYAML)
}
