package pipeline

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// heldHuntLeadBatch caps the held drafts one cycle asks a model about. Each
// costs a writer call and a check, made before the cycle's own items.
const heldHuntLeadBatch = editorialReleaseBatch

// heldHuntLeadUnansweredLimit ends the pass of a cycle after this many
// requests the model did not answer. An outage then costs a few failed calls
// per cycle and uses up no draft's attempt, and one draft whose request cannot
// be answered does not keep the others waiting.
const heldHuntLeadUnansweredLimit = 3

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
// That lead is written by a model and fact-checked, in one attempt, when the
// brief is assembled. A brief whose attempt failed is complete and
// fact-checked, and held. Nothing asked again, also not after the writer or
// its check was corrected, so the draft waited for an operator for good.
//
// Each build asks once per held draft, newest first. An answer the model
// cache still holds costs nothing, so a build that changed neither the writer
// nor the check repeats the last result for free. A request the model did not
// answer is not the attempt of its build: the next cycle makes it again. The
// lead is stored on the draft and nothing is queued: the release of cleared
// holds reads the draft in the next cycle and publishes it under its own
// rules. A draft that release would leave to the operator is not asked about.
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
	asked, added, unanswered := 0, 0, 0
	for _, draft := range slices.Backward(held) {
		if asked == heldHuntLeadBatch || unanswered == heldHuntLeadUnansweredLimit || p.paidAdmissionClosed() || ctx.Err() != nil {
			break
		}
		notes, ok := addDraftNote(draft.ValidationNotes, huntLeadGeneratedNote)
		if !ok {
			continue
		}
		if due, err := p.huntLeadRetryDue(draft); err != nil {
			return err
		} else if !due {
			continue
		}
		repaired, outcome := p.writeGroundedHuntLead(ctx, briefHuntLeadEvidence(draft), draft.BriefYAML)
		if outcome == huntLeadUnanswered {
			unanswered++
			continue
		}
		asked++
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
		if err := p.db.RecordHuntLeadRetry(draft.ID, p.build, now, since); err != nil {
			return err
		}
	}
	if asked > 0 || unanswered > 0 {
		p.logger.Info("held drafts asked again for a hunt lead", "build", p.build, "asked", asked, "given_a_lead", added, "unanswered", unanswered)
	}
	return nil
}

// huntLeadRetryDue reports whether this build still has to ask for the hunt
// lead of a held draft: the missing lead is all the checks find in it, this
// build has not asked before, and the release of cleared holds would not
// leave the draft to the operator anyway. A draft that was updated since it
// was created is left alone: the lead writer returns a brief without its
// update history, and its brief may be public already.
func (p *Pipeline) huntLeadRetryDue(draft *storage.Draft) (bool, error) {
	if draft.UpdateCount > 0 {
		return false, nil
	}
	if issues := p.editorialIssues(draft.BriefYAML); len(issues) != 1 || issues[0] != missingDetectionCoverageFinding {
		return false, nil
	}
	if retried, err := p.db.HuntLeadRetriedBy(draft.ID, p.build); err != nil || retried {
		return false, err
	}
	stays, err := p.staysWithOperator(draft)
	return !stays, err
}
