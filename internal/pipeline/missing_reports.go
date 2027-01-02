package pipeline

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

const (
	// missingListInterval is how often NVD is asked for all it published.
	missingListInterval = 6 * time.Hour
	missingMaxIDs       = 20 // that the daily count names
)

// missingReports lists the vulnerabilities with a high score that NVD published
// since then and that have neither a brief nor the prospect of one: the pipeline
// is not working on them, and they are not among the reports known to be set
// aside. It looks at the result alone. A duplicate that was none, a merge that
// left the vulnerability out, a hold that nobody reads: each ended reports in
// silence, and the next way to do so will show up here as well.
func (m *UnbriefedCVEMonitor) missingReports(ctx context.Context, now, since time.Time, setAside []shelvedReport, drafts draftCache) ([]shelvedReport, error) {
	if err := m.listPublished(ctx, now, since); err != nil {
		return nil, err
	}
	known := make(map[string]bool, len(setAside))
	for _, r := range setAside {
		known[r.SourceID] = true
	}
	var missing []shelvedReport
	var unreported []scraper.RawItem
	for _, item := range m.unreported {
		var l listingDrafts
		for _, cve := range subjectCVEs(item) {
			var err error
			if l, err = m.listing(cve, drafts); err != nil {
				return nil, err
			}
		}
		rejected, err := m.db.WasRejectedExcept(item.SourceID, shelvedReason)
		if err != nil {
			return nil, err
		}
		if l.approved || rejected {
			continue
		}
		unreported = append(unreported, item)
		if len(l.waiting) > 0 || known[item.SourceID] || now.Sub(item.PublishedAt) < m.cfg.MinAge {
			continue
		}
		if inWork, err := m.db.IsInWork(item.SourceID); err != nil {
			return nil, err
		} else if !inWork {
			missing = append(missing, shelvedReport{ShelvedItem: storage.ShelvedItem{SourceID: item.SourceID, Source: item.Source, Since: item.PublishedAt}, why: shelvedMissing, item: &item})
		}
	}
	m.unreported = unreported
	return missing, nil
}

// listPublished reads from NVD what it published since then, when that is due.
func (m *UnbriefedCVEMonitor) listPublished(ctx context.Context, now, since time.Time) error {
	source, _ := m.runner.Scraper("nvd")
	lister, ok := source.(scraper.ItemLister)
	if !ok || now.Before(m.nextList) {
		return nil
	}
	items, err := lister.ItemsSince(ctx, since)
	if err != nil {
		m.nextList = now.Add(shelvedUnreadPause)
		return fmt.Errorf("listing what NVD published: %w", err)
	}
	m.nextList = now.Add(missingListInterval)
	m.unreported = slices.DeleteFunc(items, func(item scraper.RawItem) bool { return isLowValueItem(item) != "" })
	return nil
}
