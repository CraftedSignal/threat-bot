package pipeline

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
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
// works on it, when only the metadata of its source changed, and when its
// vulnerability is older than what still counts as news: a report of it would
// reach subscribers now.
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
	for draft, err := range p.db.UntouchedHeldDraftsSince(news) {
		if err != nil {
			return err
		}
		if item, comes := round[ownSourceID(draft)]; comes && (item.PublishedAt.IsZero() || !item.PublishedAt.Before(news)) {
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
		// A replay has removed the mark that the source was seen.
		if seen, err := p.db.HasSeen(sourceID); err != nil {
			return err
		} else if seen && p.sourceRevisionUnchanged(round[sourceID], storage.ContentIndexEntry{DraftID: draft.ID}) {
			continue
		}
		discarded, err := p.db.DiscardHeldDraft(draft, shelvedReason)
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

// holdEnded reports whether a saved state waits for a person to decide about a
// brief that has been thrown away since (see discardShelvedDrafts).
func (p *Pipeline) holdEnded(state processingCandidate) (bool, error) {
	if !state.ReviewHold || state.RebuildDraftID == "" {
		return false, nil
	}
	draft, err := p.db.GetDraft(state.RebuildDraftID)
	return draft != nil && draft.Status == storage.StatusRejected && draft.RejectReason == shelvedReason, err
}
