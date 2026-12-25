package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
)

const (
	// unbriefedCVEReplayedPrefix keys, per source item, the time the check last
	// replayed it and the build that did, in digest_state.
	unbriefedCVEReplayedPrefix = "unbriefed-cve:replayed:"
	// unbriefedCVEMaxReplaysPerCheck bounds one check's replays, each of which
	// costs model calls; the rest wait for the next check.
	unbriefedCVEMaxReplaysPerCheck = 10
)

// EnableReplay makes Check replay the given-up items of a CVE before it reports
// the CVE, once per item and build. The runner says which sources are enabled
// and how far back a replayed item is still accepted.
func (m *UnbriefedCVEMonitor) EnableReplay(runner *scraper.Runner, build string) {
	m.runner, m.build = runner, build
}

// replayGivenUp queues the kept copies of the cases' quarantined items. A case
// with a waiting draft is left alone: a replay could create a second one.
func (m *UnbriefedCVEMonitor) replayGivenUp(ctx context.Context, cases []UnbriefedCVE, now time.Time) error {
	if m.runner == nil {
		return nil
	}
	cutoff := now.Add(-m.runner.Lookback())
	replayed := 0
	for _, c := range cases {
		if len(c.heldDrafts) > 0 {
			continue
		}
		for _, id := range c.quarantined {
			if replayed == unbriefedCVEMaxReplaysPerCheck || ctx.Err() != nil {
				return ctx.Err()
			}
			queued, err := m.replayItem(c.cve, id, cutoff, now)
			if err != nil {
				return fmt.Errorf("replaying %s: %w", id, err)
			}
			if queued {
				replayed++
			}
		}
	}
	return nil
}

// replayItem queues one item from its kept copy, unless this build has done so
// before, a queued revision of the item is not finished, its source is not
// enabled or there is no usable copy. A source that fetches by ID is not asked
// live, unlike by `sources replay`: a copy exists only while it is the latest
// revision the bot processed, and an unfinished queued one is checked here.
func (m *UnbriefedCVEMonitor) replayItem(cve, id string, cutoff, now time.Time) (bool, error) {
	key := unbriefedCVEReplayedPrefix + id
	mark, err := m.db.GetDigestState(key)
	if err != nil || (mark != nil && mark.Period == m.build) {
		return false, err
	}
	source, _, _ := strings.Cut(id, ":")
	if _, enabled := m.runner.Scraper(source); !enabled {
		return false, nil
	}
	// A replay would put the copy in place of that revision and delete its
	// checkpoint. This also leaves an item held for review alone.
	if unfinished, err := m.db.HasUnfinishedRevision(id); err != nil || unfinished {
		return false, err
	}
	kept, ok, err := m.db.KeptQuarantinedItem(id)
	if err != nil || !ok {
		return false, err
	}
	item, tooOld, unusable := scraper.ReadKeptItem(kept, id, cutoff)
	if unusable != nil || tooOld {
		return false, nil
	}
	itemJSON, err := json.Marshal(item)
	if err != nil {
		return false, err
	}
	// The replay removes the quarantine record, so its reason is read first.
	reason, _, err := m.db.PipelineQuarantineReason(id)
	if err != nil {
		return false, err
	}
	// Marked before queued: a store that fails ends in one WARN from Run, never
	// in a replay every check.
	if err := m.db.SaveDigestState(key, now, m.build); err != nil {
		return false, fmt.Errorf("saving replay mark: %w", err)
	}
	if err := m.db.QueueReplay(item.Source, item.SourceID, string(itemJSON)); err != nil {
		return false, err
	}
	m.logger.Info("widely reported CVE has no brief: replaying its given-up item",
		"cve", cve, "source_id", id, "build", m.build, "reason", reason)
	return true, nil
}

// replayUnderWay reports whether an item of the case was replayed less than
// MinAge ago: the alert waits for the bot's own attempt.
func (m *UnbriefedCVEMonitor) replayUnderWay(c UnbriefedCVE, now time.Time) (bool, error) {
	for _, id := range c.ids {
		mark, err := m.db.GetDigestState(unbriefedCVEReplayedPrefix + id)
		if err != nil {
			return false, fmt.Errorf("reading replay mark of %s: %w", id, err)
		}
		if mark != nil && now.Sub(mark.LastPublished) < m.cfg.MinAge {
			return true, nil
		}
	}
	return false, nil
}
