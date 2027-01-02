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
	// unbriefedCVEReplayedPrefix keys, per source item, the time the check
	// first replayed it, in digest_state.
	unbriefedCVEReplayedPrefix = "unbriefed-cve:replayed:"
	// unbriefedCVEMaxReplaysPerCheck bounds one check's replays, each of which
	// costs model calls; the rest wait for the next check.
	unbriefedCVEMaxReplaysPerCheck = 10
)

// EnableReplay makes Check replay the items of a CVE that another build gave
// up before it reports the CVE. The runner says which sources are enabled and
// how far back a replayed item is still accepted; pickup is how long a queued
// replay may wait until the service polls it.
func (m *UnbriefedCVEMonitor) EnableReplay(runner *scraper.Runner, build string, pickup time.Duration) {
	m.runner, m.build, m.pickup = runner, build, pickup
}

// replayGivenUp queues the kept copies of the cases' given-up items. A case with
// a waiting draft is left alone: a replay could create a second one. One item
// that fails does not stop the others. It returns how many of the cases, from
// the first, may be reported: all of them unless the bound or a cancelled
// context stopped it in one.
func (m *UnbriefedCVEMonitor) replayGivenUp(ctx context.Context, cases []UnbriefedCVE, now time.Time, drafts draftCache) (int, error) {
	if m.runner == nil || m.build == "" {
		return len(cases), nil
	}
	cutoff := now.Add(m.pickup - m.runner.Lookback())
	replayed := 0
	var errs []error
	for i, c := range cases {
		if len(c.heldDrafts) > 0 {
			continue
		}
		for _, item := range c.quarantined {
			if replayed == unbriefedCVEMaxReplaysPerCheck || ctx.Err() != nil {
				return i, errors.Join(append(errs, ctx.Err())...)
			}
			queued, err := m.replayItem(c.cve, item, cutoff, now, drafts)
			if err != nil {
				errs = append(errs, fmt.Errorf("replaying %s: %w", item.id, err))
			}
			if queued {
				replayed++
			}
		}
	}
	return len(cases), errors.Join(errs...)
}

// replayItem replays one item of a widely reported CVE.
func (m *UnbriefedCVEMonitor) replayItem(cve string, given quarantinedItem, cutoff, now time.Time, drafts draftCache) (bool, error) {
	reason, queued, err := m.queueGivenUp(given, cutoff, now, drafts)
	if err != nil || !queued {
		return false, err
	}
	m.logger.Info("widely reported CVE has no brief: replaying its given-up item",
		"cve", cve, "source_id", given.id, "build", m.build, "reason", reason)
	return true, nil
}

// queueGivenUp queues one item from its kept copy, unless a CVE it names has a
// waiting draft or is not named by the source item itself, its source is not
// enabled, there is no usable copy or
// storage.ReplayGivenUpItem refuses it. A source that fetches by ID is not asked
// live, unlike by `sources replay`: a copy exists only while it is the latest
// revision the bot processed, and an unfinished queued one is refused.
func (m *UnbriefedCVEMonitor) queueGivenUp(given quarantinedItem, cutoff, now time.Time, drafts draftCache) (reason string, queued bool, err error) {
	for _, named := range given.cves {
		l, err := m.listing(named, drafts)
		if err != nil || len(l.waiting) > 0 {
			return "", false, err
		}
	}
	source, _, _ := strings.Cut(given.id, ":")
	if _, enabled := m.runner.Scraper(source); !enabled {
		return "", false, nil
	}
	kept, ok, err := m.db.KeptQuarantinedItem(given.id)
	if err != nil || !ok {
		return "", false, err
	}
	item, tooOld, unusable := scraper.ReadKeptItem(kept, given.id, cutoff)
	if unusable != nil || tooOld {
		return "", false, nil
	}
	// Once queued, the item counts only for the CVEs it names itself; for any
	// other CVE of its record the check would lose sight of it.
	subjects := subjectCVEs(item)
	for _, named := range given.cves {
		if !slices.Contains(subjects, named) {
			return "", false, nil
		}
	}
	itemJSON, err := json.Marshal(item)
	if err != nil {
		return "", false, err
	}
	return m.db.ReplayGivenUpItem(storage.GivenUpReplay{
		SourceID: item.SourceID, Source: item.Source,
		KeptJSON: kept, ItemJSON: string(itemJSON),
		Build: m.build, MarkKey: unbriefedCVEReplayedPrefix + given.id, Now: now,
	})
}

// replayUnderWay reports whether the earliest first replay among the items that
// count for the case's CVE is less than MinAge ago: the alert waits for the
// bot's own attempt. An item's mark is written once and never moved.
func (m *UnbriefedCVEMonitor) replayUnderWay(c UnbriefedCVE, now time.Time) (bool, error) {
	var earliest time.Time
	for _, id := range c.ids {
		mark, err := m.db.GetDigestState(unbriefedCVEReplayedPrefix + id)
		if err != nil {
			return false, fmt.Errorf("reading replay mark of %s: %w", id, err)
		}
		if mark != nil && (earliest.IsZero() || mark.LastPublished.Before(earliest)) {
			earliest = mark.LastPublished
		}
	}
	return !earliest.IsZero() && now.Sub(earliest) < m.cfg.MinAge, nil
}
