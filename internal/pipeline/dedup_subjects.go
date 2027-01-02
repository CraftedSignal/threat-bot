package pipeline

import (
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// Every consuming match (including URL/title/fingerprint overlap) routes the
// entire report. A target that covers only its first subject cannot absorb
// the rest: merging filters them out, and rebuilding it is held for changing
// the report's scope. Let that report follow the ordinary new-item path.
// Source revisions bypass this check and continue to their canonical editor.
func (d *Deduplicator) subjectEntries(item scraper.RawItem, extraction *ExtractionResult, entries []storage.ContentIndexEntry) []storage.ContentIndexEntry {
	if len(entries) == 0 {
		return entries
	}
	subjects := sortedCVEIDs(candidateSubjectCVEs(item, extraction))
	if len(subjects) < 2 {
		return entries
	}
	var chains [][]string
	if extraction != nil {
		chains = extraction.ChainedCVEs
	}
	var accepted []storage.ContentIndexEntry
	accepts := make(map[string]bool)
	for _, entry := range entries {
		accept, checked := accepts[entry.DraftID]
		if !checked {
			if brief := d.stored(entry.DraftID); brief.live() {
				targets := d.factsOf(brief).cves
				accept = len(targets) > 0 && cvesAccepted(targets, subjects, cveChains(chains))
			}
			accepts[entry.DraftID] = accept
		}
		if accept {
			accepted = append(accepted, entry)
		}
	}
	return accepted
}
