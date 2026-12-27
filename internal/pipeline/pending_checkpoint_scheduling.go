package pipeline

import (
	"context"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

const pendingCheckpointPageSize = 100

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
	next.RetryAt = time.Now().UTC().Truncate(time.Millisecond).Add(time.Millisecond)
	_, err := p.db.ReplaceProcessingCheckpointIfUnchanged(cp, next)
	return err
}

type pendingGroundingIdentity struct{ source, stage, scope string }

func (p *Pipeline) recoverPendingGroundingSchedule(ctx context.Context) error {
	if p.pendingGroundingScheduleRecovered {
		return nil
	}
	refs, err := p.db.ListBatchJobReferences()
	if err != nil {
		return err
	}
	// The manifest owner verifies the exact persistent key. Checkpoint fields
	// alone cannot distinguish paid work from an operator's terminal hold.
	runnable := map[pendingGroundingIdentity]bool{}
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
		if valid {
			runnable[pendingGroundingIdentity{req.Metadata.SourceID, parentStage, req.Scope}] = true
		}
	}
	for after := ""; ; {
		if err := ctx.Err(); err != nil {
			return err
		}
		page, err := p.db.ZeroRetryProcessingCheckpoints(after, pendingCheckpointPageSize)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			break
		}
		for _, cp := range page {
			after = cp.SourceID
			var state processingCandidate
			if yaml.Unmarshal([]byte(cp.Payload), &state) != nil || state.Item.SourceID != cp.SourceID || state.Stage != "" || state.ClaimAssessment != nil || state.QualityRetry || state.ReviewHold || state.GroundingFailure != nil || state.GroundingAcceptedDigest != "" || state.MergeDraftID != "" || state.RebuildDraftID != "" || strings.TrimSpace(state.BriefYAML) == "" || !p.currentCandidateEvidence(state) || state.GroundingAttemptCount < 1 || state.GroundingAttemptCount > p.maxGroundingAttempts || state.GroundingDeferredReservation == "" {
				continue
			}
			suffix := "/initial"
			if state.GroundingDeferredStage == "grounding_recheck" {
				suffix = "/recheck"
			} else if state.GroundingDeferredStage != "grounding" {
				continue
			}
			scope, valid := retainedGroundingScopeDigest(state)
			if !valid || !runnable[pendingGroundingIdentity{cp.SourceID, state.GroundingDeferredStage, "grounding:" + state.GroundingDeferredReservation + ":" + scope + suffix}] {
				continue
			}
			token, err := p.db.GroundingAttemptToken(cp.SourceID, state.GroundingAttemptCount)
			if err != nil {
				return err
			}
			if token != state.GroundingDeferredReservation {
				continue
			}
			if err := p.schedulePendingCheckpoint(cp); err != nil {
				return err
			}
		}
	}
	p.pendingGroundingScheduleRecovered = true
	return nil
}
