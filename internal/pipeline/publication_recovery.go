package pipeline

import (
	"errors"
	"fmt"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// The DB commits this intent alongside the draft. Publisher enqueue persists its
// own outbox before acknowledgement; a crash between them only replays the same
// canonical snapshot, never loses an update or creates a second brief.
// A publication of a waiting draft finishes it, whichever step queued it.
func (p *Pipeline) enqueuePublicationIntent(intent storage.PublicationIntent) error {
	draft, err := p.db.GetDraft(intent.DraftID)
	if err != nil {
		return err
	}
	if intent.CompleteDraft || draft.Status == storage.StatusPending {
		err = p.queueDraftPublication(intent.BriefYAML, intent.DraftID, intent.ClaimKey)
	} else {
		if editorial, ok := p.publisher.(interface{ PublishEditorial(string) error }); ok {
			err = editorial.PublishEditorial(intent.BriefYAML)
		} else {
			err = p.publisher.Publish(intent.BriefYAML)
		}
	}
	if err != nil {
		return err
	}
	return p.db.DeletePublicationIntent(intent.DraftID, intent.BriefYAML)
}
func (p *Pipeline) recoverPublicationIntents() error {
	ids, err := p.db.ManualPublicationIDs()
	if err != nil {
		return err
	}
	var recoveryErrors []error
	for _, id := range ids {
		if p.manualRecovery == nil {
			recoveryErrors = append(recoveryErrors, fmt.Errorf("manual publication %s requires selected native recovery capability", id))
			continue
		}
		if err := p.manualRecovery(id); err != nil {
			recoveryErrors = append(recoveryErrors, fmt.Errorf("manual publication %s retained: %w", id, err))
		}
	}
	if !p.autoPublish || p.publisher == nil {
		return errors.Join(recoveryErrors...)
	}
	intents, err := p.db.ListPublicationIntents()
	if err != nil {
		return err
	}
	for _, intent := range intents {
		if intent.Mode == storage.ManualPublicationMode {
			continue
		}
		draft, err := p.db.GetDraft(intent.DraftID)
		if err != nil {
			return err
		}
		if draft == nil || draft.Status == storage.StatusRejected || draft.BriefYAML != intent.BriefYAML {
			// The first publication of a pending draft is still owed when an
			// update that queues nothing itself changed the draft: it follows
			// the draft, and the gate below decides about the current content.
			retargeted := false
			if draft != nil && draft.Status == storage.StatusPending && intent.CompleteDraft {
				if retargeted, err = p.db.RetargetPublicationIntent(intent.DraftID, intent.BriefYAML, draft.BriefYAML); err != nil {
					return err
				}
			}
			if !retargeted {
				p.logger.Warn("discarding superseded publication intent", "draft_id", intent.DraftID)
				if err := p.db.DeletePublicationIntent(intent.DraftID, intent.BriefYAML); err != nil {
					return err
				}
				continue
			}
			intent.BriefYAML = draft.BriefYAML
		}
		if validator, ok := p.publisher.(interface{ ValidatePublication(string) error }); ok {
			if gateErr := validator.ValidatePublication(intent.BriefYAML); gateErr != nil {
				if err := p.db.HoldPublicationIntent(intent.DraftID, intent.BriefYAML, gateErr.Error()); err != nil {
					recoveryErrors = append(recoveryErrors, err)
				}
				p.logger.Warn("retained publication requires editorial review", "draft_id", intent.DraftID, "error", gateErr)
				continue
			}
		}
		if err := p.enqueuePublicationIntent(intent); err != nil {
			recoveryErrors = append(recoveryErrors, fmt.Errorf("recovering publication for %s: %w", intent.DraftID, err))
		}
	}
	return errors.Join(recoveryErrors...)
}
