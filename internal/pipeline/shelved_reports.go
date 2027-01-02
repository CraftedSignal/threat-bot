package pipeline

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// shelvedReason is why a brief that was set aside is rejected.
const shelvedReason = "set aside before publication; its source came again and starts over"

// discardShelvedDrafts rejects the briefs that were set aside before
// publication and whose own source is among the items of this round, because it
// changed or is replayed. No reader has seen such a brief, so there is nothing
// to protect: its source is new work. Left in place, the brief made the changed
// source wait for an editor and the replayed one end as a duplicate. It runs
// before the round is planned, so that the planning sees new work, too.
//
// A brief stays when it is or may become public, when a person or a correction
// works on it, and when its vulnerability is older than what still counts as
// news: a report of it would reach subscribers now.
func (p *Pipeline) discardShelvedDrafts(items []scraper.RawItem, now time.Time) error {
	feed, ok := p.publisher.(interface {
		PublishedBriefs() (map[string][]string, error)
	})
	if !ok || !p.autoPublish || len(items) == 0 {
		return nil
	}
	round := make(map[string]scraper.RawItem, len(items))
	for _, item := range items {
		round[item.SourceID] = item
	}
	news := now.Add(-editorialHoldReleaseWindow)
	// Read first: rejecting writes, and must not do so under the open read.
	var shelved []*storage.Draft
	for draft, err := range p.db.HeldDraftsSince(news) {
		if err != nil {
			return err
		}
		if item, comes := round[ownSourceID(draft)]; comes && hasEditorialHold(draft.ValidationNotes) && (item.PublishedAt.IsZero() || !item.PublishedAt.Before(news)) {
			shelved = append(shelved, draft)
		}
	}
	if len(shelved) == 0 {
		return nil
	}
	public, err := feed.PublishedBriefs()
	if err != nil {
		return fmt.Errorf("reading which briefs are public: %w", err)
	}
	for _, draft := range shelved {
		if _, published := public[publicationString(parseBriefFrontmatter(draft.BriefYAML)["id"])]; published {
			continue
		}
		sourceID := ownSourceID(draft)
		hold, err := p.revisionHold(sourceID, draft.ID)
		if err != nil {
			return err
		}
		discarded, err := p.db.DiscardHeldDraft(draft, shelvedReason, hold)
		if err != nil {
			return fmt.Errorf("rejecting a brief set aside: %w", err)
		}
		if discarded {
			p.logger.Info("report set aside before publication starts over", "source_id", sourceID, "draft_id", draft.ID)
		}
	}
	return nil
}

// ownSourceID is the item a draft was written from: the first of its sources
// that belongs to the draft's source.
func ownSourceID(draft *storage.Draft) string {
	var ids []string
	if json.Unmarshal([]byte(draft.SourceIDs), &ids) != nil {
		return ""
	}
	for _, id := range ids {
		if strings.HasPrefix(id, draft.Source+":") {
			return id
		}
	}
	return ""
}

// revisionHold returns the saved hold of a changed source that refers to the
// draft, or nil.
func (p *Pipeline) revisionHold(sourceID, draftID string) (*storage.ProcessingCheckpoint, error) {
	cp, err := p.db.GetProcessingCheckpoint(sourceID)
	if err != nil || cp == nil {
		return nil, err
	}
	var state processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		return nil, fmt.Errorf("decoding processing checkpoint: %w", err)
	}
	if !state.ReviewHold || state.RebuildDraftID != draftID {
		return nil, nil
	}
	return cp, nil
}
