package pipeline

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

// editorialHoldReleaseWindow bounds the held drafts a cycle reads again, by
// the same measure that decides whether a KEV listing is still news: an older
// draft would reach subscribers as an old item, so it stays with the operator.
const editorialHoldReleaseWindow = KEVNotifyWithin

// editorialReleaseBatch caps the drafts one cycle releases at one flush, so
// that a corrected check which clears many holds reaches the feed and its
// subscribers over several cycles instead of in one burst.
const editorialReleaseBatch = flushBatchSize

// editorialIssues runs the checks that hold a draft for editorial review:
// publication consistency and, when the bot publishes, the publication
// contract of the publisher.
func (p *Pipeline) editorialIssues(briefYAML string) []string {
	issues := ValidatePublicationConsistency(briefYAML)
	if len(issues) == 0 && p.autoPublish && p.publisher != nil {
		if validator, ok := p.publisher.(interface{ ValidatePublication(string) error }); ok {
			if err := validator.ValidatePublication(briefYAML); err != nil {
				issues = append(issues, err.Error())
			}
		}
	}
	return issues
}

// releaseClearedEditorialHolds queues recent held drafts for publication when
// the current checks no longer find anything in them. A draft is held because
// of what a check found. Once the check is corrected, or a later source fills
// the gap, nothing else reads the draft again: it would wait for a manual
// approval for good, also when a merge has made its brief public already.
// The finding stays in the notes as cleared, which keeps the next cycle from
// releasing the draft a second time.
func (p *Pipeline) releaseClearedEditorialHolds(now time.Time) error {
	if !p.autoPublish || p.publisher == nil {
		return nil
	}
	// Read the window first: a release writes, and must not do so under the
	// open read of the same table.
	var held []*storage.Draft
	for draft, err := range p.db.HeldDraftsSince(now.Add(-editorialHoldReleaseWindow)) {
		if err != nil {
			return err
		}
		held = append(held, draft)
	}
	released := 0
	for _, draft := range held {
		notes, cleared := clearEditorialHolds(draft.ValidationNotes)
		if len(cleared) == 0 || len(p.editorialIssues(draft.BriefYAML)) > 0 {
			continue
		}
		covered, err := p.coveredByAnotherBrief(draft)
		if err != nil {
			return err
		}
		if covered {
			continue
		}
		ok, err := p.db.ReleaseHeldDraft(draft, notes)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		p.logger.Info("editorial hold released: the checks no longer find anything", "draft_id", draft.ID, "cleared", cleared)
		if released++; released == editorialReleaseBatch {
			return nil
		}
	}
	return nil
}

// clearEditorialHolds rewrites the hold notes of a draft as cleared and
// returns the findings they carried. The notes are a JSON array on the first
// line; corroboration notes appended after it are kept as they are.
func clearEditorialHolds(stored string) (string, []string) {
	first, appended, hasAppended := strings.Cut(stored, "\n")
	var notes []string
	if json.Unmarshal([]byte(first), &notes) != nil {
		return "", nil
	}
	var cleared []string
	for i, note := range notes {
		if finding, held := strings.CutPrefix(note, storage.EditorialHoldNotePrefix); held {
			notes[i] = storage.EditorialHoldClearedPrefix + finding
			cleared = append(cleared, finding)
		}
	}
	rewritten, err := json.Marshal(notes)
	if err != nil || len(cleared) == 0 {
		return "", nil
	}
	if hasAppended {
		return string(rewritten) + "\n" + appended, cleared
	}
	return string(rewritten), cleared
}

// hasEditorialHold reports whether the notes of a draft carry a hold.
func hasEditorialHold(notes string) bool {
	_, held := clearEditorialHolds(notes)
	return len(held) > 0
}

// coveredByAnotherBrief reports whether another brief already carries a CVE
// of the held draft, so that releasing the draft would publish a second brief
// about the same vulnerability. An approved draft covers its CVEs, and so
// does a pending one whose brief is public or about to be: it was approved
// before, a later source merge published it, or it is not held (in flight,
// or released and waiting for its feed commit). Of two drafts that are only
// held, the older is released.
func (p *Pipeline) coveredByAnotherBrief(draft *storage.Draft) (bool, error) {
	for cve := range briefCVEIDs(parseBriefFrontmatter(draft.BriefYAML)) {
		indexed, err := p.db.NonRejectedDraftsIndexedForCVE(cve)
		if err != nil {
			return false, err
		}
		for _, other := range indexed {
			if other.ID == draft.ID || !briefListsCVE(other.BriefYAML, cve) {
				continue
			}
			if other.Status == storage.StatusApproved {
				return true, nil
			}
			pending, err := p.db.GetDraft(other.ID)
			if err != nil {
				return false, err
			}
			if pending != nil && (pending.ReviewedAt != nil || pending.UpdateCount > 0 || !hasEditorialHold(pending.ValidationNotes)) {
				return true, nil
			}
		}
	}
	return false, nil
}
