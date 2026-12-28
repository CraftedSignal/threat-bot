package pipeline

import (
	"context"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// schedulePendingCheckpoint changes only scheduling, never the serialized
// candidate or its paid identities. A newer checkpoint always wins the CAS.
func (p *Pipeline) schedulePendingCheckpoint(cp storage.ProcessingCheckpoint) error {
	if !cp.RetryAt.IsZero() {
		return nil
	}
	var state processingCandidate
	if yaml.Unmarshal([]byte(cp.Payload), &state) != nil || state.Item.SourceID != cp.SourceID || state.ReviewHold || state.GroundingFailure != nil {
		return nil
	}
	item, current := p.currentCandidateItem(state)
	if !current || cp.InputKey != p.processingInputKey(item) {
		return nil
	}
	next := cp
	// SQLite's due lane compares julianday at millisecond precision. Advance
	// beyond the current millisecond so a just-delivered item gets one next turn.
	next.RetryAt = pendingCheckpointRetryAt()
	_, err := p.db.ReplaceProcessingCheckpointIfUnchanged(cp, next)
	return err
}

func pendingCheckpointRetryAt() time.Time {
	return time.Now().UTC().Truncate(time.Millisecond).Add(time.Millisecond)
}

type pendingGroundingIdentity struct{ stage, scope string }
type pendingGroundingAdmissionIdentity struct{ sourceID, revision string }

func (p *Pipeline) recoverPendingGroundingSchedule(ctx context.Context, items []scraper.RawItem) error {
	admitted := make(map[pendingGroundingAdmissionIdentity]bool, len(items))
	for _, item := range items {
		admitted[pendingGroundingAdmissionIdentity{item.SourceID, item.ContentRevision()}] = true
	}
	refs, err := p.db.ListBatchJobReferences()
	if err != nil {
		return err
	}
	// The manifest owner verifies the exact persistent key. Checkpoint fields
	// alone cannot distinguish paid work from an operator's terminal hold.
	runnable := map[string]map[pendingGroundingIdentity]bool{}
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return err
		}
		state := llm.BatchJobReferenceState(ref.Reference)
		if state != "remote" && state != "creating" {
			continue
		}
		raw, exists, err := p.db.GetLLMCache(ref.RequestKey)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		req, valid := llm.RetainedStructuredRequest(raw, ref.RequestKey)
		if !valid {
			continue
		}
		parentStage, valid := llm.GroundingSequenceParentStage(req)
		if valid && req.Metadata.SourceID != "" {
			if runnable[req.Metadata.SourceID] == nil {
				runnable[req.Metadata.SourceID] = map[pendingGroundingIdentity]bool{}
			}
			runnable[req.Metadata.SourceID][pendingGroundingIdentity{parentStage, req.Scope}] = true
		}
	}
	// Retained owners identify the exact checkpoints to inspect. Revisit them
	// each pass: a delivered item can be blocked before processItem consumes it.
	// Ordinary retries retain their existing one-shot selector semantics.
	for source, identities := range runnable {
		if err := ctx.Err(); err != nil {
			return err
		}
		cp, err := p.db.GetProcessingCheckpoint(source)
		if err != nil {
			return err
		}
		if cp == nil || !cp.RetryAt.IsZero() && time.Now().Before(cp.RetryAt) {
			continue
		}
		var state processingCandidate
		if yaml.Unmarshal([]byte(cp.Payload), &state) != nil || state.Item.SourceID != cp.SourceID || state.Stage != "" || state.ClaimAssessment != nil || state.QualityRetry || state.ReviewHold || state.GroundingFailure != nil || state.GroundingAcceptedDigest != "" || state.MergeDraftID != "" || state.RebuildDraftID != "" || strings.TrimSpace(state.BriefYAML) == "" || state.GroundingAttemptCount < 1 || state.GroundingAttemptCount > p.maxGroundingAttempts || state.GroundingDeferredReservation == "" {
			continue
		}
		item, current := p.currentCandidateItem(state)
		if !current || cp.InputKey != p.processingInputKey(item) || state.sourceRefreshDeferred(cp.InputKey) {
			continue
		}
		suffix := "/initial"
		if state.GroundingDeferredStage == "grounding_recheck" {
			suffix = "/recheck"
		} else if state.GroundingDeferredStage != "grounding" {
			continue
		}
		scope, valid := retainedGroundingScopeDigest(state)
		if !valid || !identities[pendingGroundingIdentity{state.GroundingDeferredStage, "grounding:" + state.GroundingDeferredReservation + ":" + scope + suffix}] {
			continue
		}
		token, err := p.db.GroundingAttemptToken(cp.SourceID, state.GroundingAttemptCount)
		if err != nil {
			return err
		}
		if token != state.GroundingDeferredReservation {
			continue
		}
		if cp.RetryAt.IsZero() {
			if err := p.schedulePendingCheckpoint(*cp); err != nil {
				return err
			}
		} else if !admitted[pendingGroundingAdmissionIdentity{item.SourceID, item.ContentRevision()}] {
			// This pass must consume its admitted due item before recovery can
			// move that deadline. A later unselected pass can rearm a dropped item.
			if _, err := p.db.RearmProcessingCheckpointAfterDelivery(*cp, item.ContentRevision(), pendingCheckpointRetryAt()); err != nil {
				return err
			}
		}
	}
	return nil
}
