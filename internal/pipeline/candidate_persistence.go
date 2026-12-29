package pipeline

import (
	"context"
	"fmt"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

// A nonnil owner belongs to this candidate only. Its checkpoint, reservation
// and terminal effects must never fall back to the originating source rows.
// The unexported field is absent from the existing checkpoint wire format.
type candidatePersistence interface {
	checkpoint() (*storage.ProcessingCheckpoint, error)
	save(storage.ProcessingCheckpoint) error
	clearGrounding() error
	reserveGrounding(int) (int, bool, error)
	groundingToken(int) (string, error)
	event(string, string) error
	terminal(string, bool) error
	complete(context.Context, string, []string) error
}

func (p *Pipeline) candidateCheckpointRead(s processingCandidate) (*storage.ProcessingCheckpoint, error) {
	if s.owner != nil {
		return s.owner.checkpoint()
	}
	return p.db.GetProcessingCheckpoint(s.Item.SourceID)
}
func (p *Pipeline) candidateClearGrounding(s processingCandidate) error {
	if s.owner != nil {
		return s.owner.clearGrounding()
	}
	return p.db.ClearGroundingAttempts(s.Item.SourceID)
}
func (p *Pipeline) candidateReserveGrounding(s processingCandidate, limit int) (int, bool, error) {
	if s.owner != nil {
		return s.owner.reserveGrounding(limit)
	}
	if limit > 0 {
		return p.db.ReserveGroundingAttemptWithinLimit(s.Item.SourceID, limit)
	}
	n, e := p.db.RecordGroundingAttempt(s.Item.SourceID)
	return n, e == nil, e
}
func (p *Pipeline) candidateGroundingToken(s processingCandidate, n int) (string, error) {
	if s.owner != nil {
		return s.owner.groundingToken(n)
	}
	return p.db.GroundingAttemptToken(s.Item.SourceID, n)
}
func (p *Pipeline) candidateEvent(s processingCandidate, key, stage, outcome string) error {
	if s.owner != nil {
		return s.owner.event(stage, outcome)
	}
	return p.db.RecordProcessingEvent(s.Item.SourceID, key, s.AttemptID, stage, outcome)
}
func (p *Pipeline) candidateSeen(s processingCandidate) error {
	if s.owner != nil {
		return s.owner.terminal("candidate did not meet publication gates", true)
	}
	return p.markSeen(s.Item)
}
func (p *Pipeline) candidateInvalid(s processingCandidate, err *InvalidBriefYAMLError) error {
	if s.owner != nil {
		return s.owner.terminal(err.Error(), true)
	}
	return p.quarantineInvalidBrief(s.Item, err)
}
func (p *Pipeline) candidateUngrounded(s processingCandidate, raw string, err *UngroundedBriefError) error {
	if s.owner != nil {
		return s.owner.terminal(err.Error(), true)
	}
	return p.quarantineUngrounded(s.Item, raw, err)
}

func (p *Pipeline) finishCorrectionCandidate(ctx context.Context, s processingCandidate, body string, notes []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if issues := p.editorialIssues(body); len(issues) > 0 {
		return s.owner.terminal(fmt.Sprintf("refreshed candidate remains editorially held: %v", issues), true)
	}
	return s.owner.complete(ctx, body, notes)
}

// Scheduling a newly pending correction stays with its leased intent, not the
// original ingestion queue. The row deadline is authoritative on later claims.
func correctionRetryAt(retry time.Time) time.Time {
	if retry.IsZero() {
		return time.Now()
	}
	return retry
}
