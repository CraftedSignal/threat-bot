package pipeline

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// IngestionPriorities reuses complete current coverage qualification, never the
// alert lifecycle, displayed IDs, or replay path. A canonical waiting draft has
// its own review owner and must not trigger another source-generation attempt.
func (m *UnbriefedCVEMonitor) IngestionPriorities(ctx context.Context, now time.Time) ([]storage.IngestionIdentity, error) {
	drafts := draftCache{}
	cases, err := m.qualifying(ctx, now, drafts)
	if err != nil {
		return nil, err
	}
	var out []storage.IngestionIdentity
	seen := map[storage.IngestionIdentity]bool{}
	for _, c := range cases {
		listing, err := m.listing(c.cve, drafts)
		if err != nil {
			return nil, err
		}
		if listing.approved || len(listing.waiting) > 0 {
			continue
		}
		for _, sourceID := range c.ids {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			queued, err := m.db.CurrentIngestionCandidate(sourceID)
			if err != nil {
				return nil, err
			}
			if queued == nil {
				continue
			}
			var item scraper.RawItem
			if json.Unmarshal([]byte(queued.Payload), &item) != nil || item.SourceID != queued.SourceID || item.ContentRevision() != queued.Revision || !slices.Contains(subjectCVEs(item), c.cve) {
				continue
			}
			id := storage.IngestionIdentity{SourceID: queued.SourceID, Revision: queued.Revision}
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out, nil
}
