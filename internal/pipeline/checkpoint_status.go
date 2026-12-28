package pipeline

import (
	"errors"
	"sort"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// Diagnostic parsing has its own small bound; it never resumes saved work.
const maxCheckpointStatusPayloadBytes = 2 << 20

const (
	checkpointRecordedHold    = "recorded_hold"
	checkpointRecordedUnknown = "recorded_unknown"
	checkpointRetryScheduled  = "retry_scheduled"
	checkpointRetryDue        = "retry_due"
	checkpointUnscheduled     = "saved_unscheduled"

	checkpointGroundingContract = "grounding_evidence_contract"
	checkpointGroundingUnknown  = "grounding_hold_unknown"
	checkpointClaimUnsupported  = "discovery_claim_unsupported"
	checkpointClaimUnknown      = "claim_assessment_unknown"
	checkpointEditorialHold     = "editorial_review"
	checkpointMissing           = "checkpoint_missing"
	checkpointReadFailed        = "checkpoint_read_failed"
	checkpointRetryInvalid      = "retry_time_invalid"
	checkpointPayloadTooLarge   = "checkpoint_payload_too_large"
	checkpointPayloadInvalid    = "checkpoint_payload_invalid"
	checkpointSourceMismatch    = "checkpoint_source_mismatch"
)

type checkpointIdentity struct{ id, source string }

// recordedCheckpointStatus describes only the saved record. It does not
// validate current policy/evidence compatibility, infer provider ownership,
// decide factual correctness or authorize an operator action.
type recordedCheckpointStatus struct {
	SourceID      string   `json:"source_id"`
	RecordedState string   `json:"recorded_state"`
	Reasons       []string `json:"reasons"`
	RetryAt       string   `json:"retry_at,omitempty"`
}

type checkpointStatusCache map[string]recordedCheckpointStatus

// checkpointDiagnostics runs only after evidence streaming has closed, and
// only for the already displayed IDs. Cache finite summaries, never payloads.
func (m *UnbriefedCVEMonitor) checkpointDiagnostics(c *UnbriefedCVE, cache checkpointStatusCache, now time.Time) {
	c.checkpointStatuses = make([]recordedCheckpointStatus, 0, len(c.checkpointIDs))
	for _, identity := range c.checkpointIDs {
		status, ok := cache[identity.id]
		if !ok {
			cp, err := m.db.GetProcessingCheckpoint(identity.id)
			status = describeStoredProcessingCheckpoint(identity, cp, err, now)
			cache[identity.id] = status
		}
		c.checkpointStatuses = append(c.checkpointStatuses, status)
	}
}

func unknownCheckpointStatus(id, reason string) recordedCheckpointStatus {
	return recordedCheckpointStatus{SourceID: id, RecordedState: checkpointRecordedUnknown, Reasons: []string{reason}}
}

// describeStoredProcessingCheckpoint deliberately does not render arbitrary
// stored metadata or errors. A checker-output contract failure is not a
// negative factual verdict about a brief. Unknown data remains diagnostic
// uncertainty, never a reason to suppress a missing-brief alert.
func describeStoredProcessingCheckpoint(identity checkpointIdentity, cp *storage.ProcessingCheckpoint, readErr error, now time.Time) recordedCheckpointStatus {
	if readErr != nil {
		var invalidTime *time.ParseError
		if cp != nil && errors.As(readErr, &invalidTime) {
			return unknownCheckpointStatus(identity.id, checkpointRetryInvalid)
		}
		return unknownCheckpointStatus(identity.id, checkpointReadFailed)
	}
	if cp == nil {
		return unknownCheckpointStatus(identity.id, checkpointMissing)
	}
	if len(cp.Payload) > maxCheckpointStatusPayloadBytes {
		return unknownCheckpointStatus(identity.id, checkpointPayloadTooLarge)
	}
	var state processingCandidate
	if yaml.Unmarshal([]byte(cp.Payload), &state) != nil {
		return unknownCheckpointStatus(identity.id, checkpointPayloadInvalid)
	}
	if cp.SourceID != identity.id || state.Item.SourceID != identity.id || state.Item.Source != identity.source {
		return unknownCheckpointStatus(identity.id, checkpointSourceMismatch)
	}
	status := recordedCheckpointStatus{SourceID: identity.id, RecordedState: checkpointUnscheduled, Reasons: []string{}}
	held := false
	if state.GroundingFailure != nil {
		reason := checkpointGroundingUnknown
		if state.GroundingFailure.Kind == (&omissionEvidenceContractError{}).FailureKind() {
			reason = checkpointGroundingContract
		}
		status.Reasons = append(status.Reasons, reason)
		held = true
	}
	if assessment := state.ClaimAssessment; assessment != nil {
		switch assessment.Outcome {
		case "unsupported":
			status.Reasons = append(status.Reasons, checkpointClaimUnsupported)
			held = true
		case "pending", "transient", "accepted":
			// These saved outcomes alone cannot prove a remote owner or
			// current compatibility. Only expose the retry timestamp below.
		default:
			status.Reasons = append(status.Reasons, checkpointClaimUnknown)
		}
	}
	if state.ReviewHold {
		status.Reasons = append(status.Reasons, checkpointEditorialHold)
		held = true
	}
	sort.Strings(status.Reasons)
	switch {
	case held:
		status.RecordedState = checkpointRecordedHold
	case len(status.Reasons) > 0:
		status.RecordedState = checkpointRecordedUnknown
	case !cp.RetryAt.IsZero():
		status.RecordedState = checkpointRetryDue
		if now.Before(cp.RetryAt) {
			status.RecordedState = checkpointRetryScheduled
		}
		status.RetryAt = cp.RetryAt.UTC().Format(time.RFC3339Nano)
	}
	return status
}
