package pipeline

import (
	"cmp"
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// heldHuntLeadBatch caps the held drafts one cycle asks a model about. Each
// costs a writer call and a check, and both once more when the check refuses
// the lead, made before the cycle's own items.
const heldHuntLeadBatch = editorialReleaseBatch

// heldHuntLeadUnansweredLimit ends the pass of a cycle after this many
// requests that got no usable answer, so that an outage costs a few failed
// calls per cycle.
const heldHuntLeadUnansweredLimit = 3

// A request that got no usable answer is not the attempt of its build. The
// build leaves the draft alone for heldHuntLeadUnansweredPause and asks again,
// and after heldHuntLeadUnansweredTries such requests in a row it stops asking.
// An outage shorter than the pauses between those tries, ten hours, uses up no
// attempt, however short the cycles are. A request that fails the same way
// every time is made six times, not in every cycle for a week.
const (
	heldHuntLeadUnansweredPause = 2 * time.Hour
	heldHuntLeadUnansweredTries = 6
)

// huntLeadEvidenceFields are the parts of a brief a hunt lead may be written
// from, the most telling first: what the model wrote about the threat and the
// fact checker accepted. The assessments, priorities, scores and identifiers
// the pipeline adds are left out.
var huntLeadEvidenceFields = []string{"title", "summary", "ttps", "content", "threat_actor", "affected_vendors", "affected_products", "affected_os", "cves", "iocs", "action_plan"}

// briefHuntLeadEvidence is the evidence for the hunt lead of a draft whose
// source item is gone: the brief itself, as the fact checker accepted it. A
// lead written from it and checked against it can say nothing the brief does
// not say already.
func briefHuntLeadEvidence(draft *storage.Draft) huntLeadEvidence {
	var view map[string]any
	_ = yaml.Unmarshal([]byte(groundingView(draft.BriefYAML, "")), &view)
	var text strings.Builder
	for _, field := range huntLeadEvidenceFields {
		if value, ok := view[field]; ok {
			part, _ := yaml.Marshal(map[string]any{field: value})
			text.Write(part)
		}
	}
	return huntLeadEvidence{subject: slog.String("draft_id", draft.ID), title: publicationString(view["title"]), written: text.String(), checked: text.String()}
}

// retryHeldHuntLeads asks a model again for the hunt lead of recent drafts
// that are held for one reason: their brief names TTPs and has neither a rule
// nor a hunt lead to look for them.
//
// That lead is written by a model and fact-checked when the brief is
// assembled, and written once more when the check refuses it (see
// writeGroundedHuntLead). A brief whose attempt failed is complete and
// fact-checked, and held. Nothing asked again, also not after the writer or
// its check was corrected, so the draft waited for an operator for good.
//
// Each build asks once per held draft, newest first. The writer's answer to an
// unchanged request comes from the model cache. The check is asked anew, so a
// build that changed neither the writer nor the check pays for one check per
// draft and can come to another verdict on the same lead. A request that got
// no usable answer is not the attempt of its build: the draft is asked about
// again after a pause, behind the drafts not asked about yet, so that drafts
// whose request keeps failing do not keep the others waiting. The lead is
// stored on the draft and nothing is queued: the release of cleared holds
// reads the draft in the next cycle and publishes it under its own rules. A
// draft that release would leave to the operator is not asked about.
func (p *Pipeline) retryHeldHuntLeads(ctx context.Context, now time.Time) error {
	if !p.autoPublish || p.publisher == nil {
		return nil
	}
	since := now.Add(-editorialHoldReleaseWindow)
	var held []*storage.Draft
	for draft, err := range p.db.HeldDraftsSince(since) {
		if err != nil {
			return err
		}
		held = append(held, draft)
	}
	retries, err := p.db.HuntLeadRetries(p.build)
	if err != nil {
		return err
	}
	// Newest first, and the fewer requests for a draft went unanswered, the
	// earlier it is asked about.
	slices.Reverse(held)
	slices.SortStableFunc(held, func(a, b *storage.Draft) int {
		return cmp.Compare(retries[a.ID].Unanswered, retries[b.ID].Unanswered)
	})
	asked, added, unanswered := 0, 0, 0
	for _, draft := range held {
		if asked == heldHuntLeadBatch || unanswered == heldHuntLeadUnansweredLimit || p.paidAdmissionClosed() || ctx.Err() != nil {
			break
		}
		notes, ok := addDraftNote(draft.ValidationNotes, huntLeadGeneratedNote)
		if !ok {
			continue
		}
		if retry, tried := retries[draft.ID]; tried && huntLeadAttemptOver(retry, now) {
			continue
		}
		if due, err := p.huntLeadRetryDue(draft); err != nil {
			return err
		} else if !due {
			continue
		}
		repaired, outcome := p.writeGroundedHuntLead(ctx, briefHuntLeadEvidence(draft), draft.BriefYAML)
		answered := outcome != huntLeadUnanswered
		if answered {
			asked++
		} else {
			unanswered++
		}
		if outcome == huntLeadAdded {
			if issues := p.editorialIssues(repaired); len(issues) > 0 {
				p.logger.Info("held draft stays held: with a hunt lead the checks find something else", "draft_id", draft.ID, "issues", issues)
			} else if saved, err := p.db.ReviseHeldDraft(draft, repaired, notes); err != nil {
				return err
			} else if !saved {
				// The draft changed while the model was asked. The next cycle
				// reads it as it is then.
				continue
			} else {
				added++
			}
		}
		if err := p.db.RecordHuntLeadRetry(draft.ID, p.build, answered, now, since); err != nil {
			return err
		}
	}
	if asked > 0 || unanswered > 0 {
		p.logger.Info("held drafts asked again for a hunt lead", "build", p.build, "asked", asked, "given_a_lead", added, "unanswered", unanswered)
	}
	return nil
}

// huntLeadAttemptOver reports whether a build that asked for the hunt lead of
// a draft before does not ask now: a request was answered, the unanswered
// ones used up its tries, or the last of them is too recent.
func huntLeadAttemptOver(retry storage.HuntLeadRetry, now time.Time) bool {
	return retry.Unanswered == 0 || retry.Unanswered >= heldHuntLeadUnansweredTries || now.Before(retry.AskedAt.Add(heldHuntLeadUnansweredPause))
}

// huntLeadRetryDue reports whether a build that may still ask for the hunt
// lead of a held draft has reason to: the missing lead is all the checks find
// in it, and the release of cleared holds would not leave the draft to the
// operator anyway. A draft that was updated since it was created is left
// alone: the lead writer returns a brief without its update history, and its
// brief may be public already.
func (p *Pipeline) huntLeadRetryDue(draft *storage.Draft) (bool, error) {
	if draft.UpdateCount > 0 {
		return false, nil
	}
	if issues := p.editorialIssues(draft.BriefYAML); len(issues) != 1 || issues[0] != missingDetectionCoverageFinding {
		return false, nil
	}
	stays, err := p.staysWithOperator(draft)
	return !stays, err
}
