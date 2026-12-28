package scraper

import "github.com/craftedsignal/threat-bot/internal/storage"

// IngestionIdentity binds scheduling to the delivered observation, before any
// source enrichment. Scheduling never adds fields to the source payload.
func (item RawItem) IngestionIdentity() storage.IngestionIdentity {
	return storage.IngestionIdentity{SourceID: item.SourceID, Revision: item.ContentRevision()}
}

// SplitIngestionPriority preserves order and payloads within both groups.
// Runner merging and the single Process owner use the same exact identity rule.
func SplitIngestionPriority(items []RawItem, priorities []storage.IngestionIdentity) (urgent, ordinary []RawItem) {
	set := storage.IngestionPrioritySet(priorities)
	for _, item := range items {
		if set[item.IngestionIdentity()] {
			urgent = append(urgent, item)
		} else {
			ordinary = append(ordinary, item)
		}
	}
	return urgent, ordinary
}
