package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

const (
	// shelvedRestartPrefix keys, per source item, the build that last started
	// its report again, in digest_state.
	shelvedRestartPrefix = "shelved-report:"
	// shelvedUnreadPeriod stands there instead when the source could not be
	// read, which is tried again after shelvedUnreadPause.
	shelvedUnreadPeriod = "source unavailable"
	shelvedUnreadPause  = time.Hour
	// shelvedOldPeriod stands there for good once the vulnerability is too old
	// to be news: no later build needs to ask about it.
	shelvedOldPeriod = "too old"
	// shelvedRestartsPerCheck bounds the reports one check asks a source about
	// or starts: NVD allows few requests, and a restart costs model calls.
	shelvedRestartsPerCheck = 5
	shelvedCountInterval    = 24 * time.Hour
)

// The ways a report ends without being published.
const (
	shelvedHeld      = "held"      // the publication checks set its brief aside
	shelvedGivenUp   = "given_up"  // the fact check refused its brief for good
	shelvedUnchecked = "unchecked" // the fact check could not be completed
	shelvedMissing   = "missing"   // there is no record of how it ended (missing_reports.go)
)

type shelvedReport struct {
	storage.ShelvedItem
	why  string
	item *scraper.RawItem // its source item if that was read already
}

// EnableRestarts makes Run start reports again that were set aside (see
// restartShelved). It needs EnableReplay, and a bot that publishes by itself:
// otherwise a brief set aside waits for a person anyway.
func (m *UnbriefedCVEMonitor) EnableRestarts() { m.restarts = true }

// restartShelved starts the reports of recent vulnerabilities again that ended
// without being published, the latest first: those on record, and those that
// missingReports finds. Nobody is told about them one by one, and nothing else
// takes them up again. Their sources have not changed, so only another build can
// bring another result: each build starts a report once. A later version of its
// source, if queued, starts the report over by itself (see discardShelvedDrafts).
func (m *UnbriefedCVEMonitor) restartShelved(ctx context.Context, now time.Time) error {
	if !m.restarts || m.runner == nil || m.build == "" {
		return nil
	}
	news, cutoff := now.Add(-editorialHoldReleaseWindow), now.Add(m.pickup-m.runner.Lookback())
	reports, err := m.shelvedReports(news)
	if err != nil {
		return fmt.Errorf("listing reports set aside: %w", err)
	}
	var errs []error
	drafts := draftCache{}
	missing, err := m.missingReports(ctx, now, news, reports, drafts)
	reports = append(reports, missing...)
	slices.SortStableFunc(reports, func(a, b shelvedReport) int { return b.Since.Compare(a.Since) })
	if err != nil {
		errs = append(errs, err) // the count would be wrong
	} else {
		m.countShelved(reports, now)
	}
	tried := 0
	for _, r := range reports {
		if tried == shelvedRestartsPerCheck || ctx.Err() != nil {
			break
		}
		due, err := m.restartDue(r, now)
		if err != nil {
			return fmt.Errorf("reading the state of %s: %w", r.SourceID, err)
		}
		if !due {
			continue
		}
		item, asked, err := m.shelvedSource(ctx, r, cutoff)
		old := item != nil && item.PublishedAt.Before(news)
		started := false
		if err == nil && item != nil && !old {
			started, err = m.restart(r, *item, cutoff, now, drafts)
		}
		if asked || started {
			tried++
		}
		period := m.build
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("starting %s again: %w", r.SourceID, err))
			period = shelvedUnreadPeriod
		case old:
			period = shelvedOldPeriod
		}
		if err := m.db.SaveDigestState(shelvedRestartPrefix+r.SourceID, now, period); err != nil {
			return fmt.Errorf("saving the restart of %s: %w", r.SourceID, err)
		}
		if started {
			m.logger.Info("report set aside starts again", "source_id", r.SourceID, "why", r.why, "build", m.build)
		}
	}
	return errors.Join(errs...)
}

func (m *UnbriefedCVEMonitor) shelvedReports(since time.Time) ([]shelvedReport, error) {
	var reports []shelvedReport
	for draft, err := range m.db.UntouchedHeldDraftsSince(since) {
		if err != nil {
			return nil, err
		}
		if id := ownSourceID(draft); id != "" {
			reports = append(reports, shelvedReport{ShelvedItem: storage.ShelvedItem{SourceID: id, Source: draft.Source, Since: draft.CreatedAt}, why: shelvedHeld})
		}
	}
	givenUp, err := m.db.GivenUpItemsSince(since)
	if err != nil {
		return nil, err
	}
	for _, item := range givenUp {
		reports = append(reports, shelvedReport{ShelvedItem: item, why: shelvedGivenUp})
	}
	unchecked, err := m.db.UncheckedItemsSince(since)
	if err != nil {
		return nil, err
	}
	for _, item := range unchecked {
		reports = append(reports, shelvedReport{ShelvedItem: item, why: shelvedUnchecked})
	}
	return reports, nil
}

// restartDue reports whether the running build has still to start the report
// again and may: an old vulnerability is no news, the pipeline may be working on
// its source already, and a report that a person rejected is not wanted.
func (m *UnbriefedCVEMonitor) restartDue(r shelvedReport, now time.Time) (bool, error) {
	if r.Build == m.build {
		return false, nil
	}
	last, err := m.db.GetDigestState(shelvedRestartPrefix + r.SourceID)
	if err != nil {
		return false, err
	}
	if last != nil && (last.Period == m.build || last.Period == shelvedOldPeriod || last.Period == shelvedUnreadPeriod && now.Sub(last.LastPublished) < shelvedUnreadPause) {
		return false, nil
	}
	if rejected, err := m.db.WasRejectedExcept(r.SourceID, shelvedReason); err != nil || rejected {
		return false, err
	}
	inWork, err := m.db.IsInWork(r.SourceID)
	return !inWork, err
}

// shelvedSource returns the source item of a report, nil if there is none to
// start from, and whether its source was asked for it. A source that answers by
// ID is asked, because it also says whether the item still stands. An item of
// any other source, and one that was given up, comes from the copy kept of it.
func (m *UnbriefedCVEMonitor) shelvedSource(ctx context.Context, r shelvedReport, cutoff time.Time) (item *scraper.RawItem, asked bool, err error) {
	if r.item != nil {
		return r.item, false, nil
	}
	source, enabled := m.runner.Scraper(r.Source)
	if !enabled {
		return nil, false, nil
	}
	byID, ok := source.(scraper.ItemFetcher)
	if !ok || r.why == shelvedGivenUp {
		kept, ok, err := m.db.KeptQuarantinedItem(r.SourceID)
		if err != nil || !ok {
			return nil, false, err
		}
		item, tooOld, unusable := scraper.ReadKeptItem(kept, r.SourceID, cutoff)
		if unusable != nil || tooOld {
			return nil, false, nil
		}
		return &item, false, nil
	}
	items, err := byID.FetchItems(ctx, []string{r.SourceID})
	for _, item := range items {
		if item.SourceID == r.SourceID {
			return &item, true, err
		}
	}
	return nil, true, err
}

// restart queues the source item of a report, as `sources replay` does.
func (m *UnbriefedCVEMonitor) restart(r shelvedReport, item scraper.RawItem, cutoff, now time.Time, drafts draftCache) (bool, error) {
	if r.why == shelvedGivenUp {
		_, queued, err := m.queueGivenUp(quarantinedItem{id: r.SourceID, cves: subjectCVEs(item)}, cutoff, now, drafts)
		return queued, err
	}
	itemJSON, err := json.Marshal(item)
	if err != nil {
		return false, err
	}
	return m.db.QueueRestart(item.Source, item.SourceID, string(itemJSON))
}

// countShelved logs once a day how many reports were set aside and which are
// missing. Each is logged when it happens, among thousands of other lines, and
// none raises an alert.
func (m *UnbriefedCVEMonitor) countShelved(reports []shelvedReport, now time.Time) {
	if now.Before(m.nextCount) {
		return
	}
	m.nextCount = now.Add(shelvedCountInterval)
	count := map[string]int{}
	var missing []string
	for _, r := range reports {
		count[r.why]++
		if r.why == shelvedMissing && len(missing) < missingMaxIDs {
			missing = append(missing, r.SourceID)
		}
	}
	m.logger.Info("reports set aside in the last seven days", shelvedHeld, count[shelvedHeld], shelvedGivenUp, count[shelvedGivenUp], shelvedUnchecked, count[shelvedUnchecked],
		shelvedMissing, count[shelvedMissing], "missing_ids", strings.Join(missing, ","))
}
