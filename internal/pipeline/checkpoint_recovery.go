package pipeline

import (
	"encoding/hex"
	"fmt"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

const contractRecoveryVersion = 1
const contractRecoveryMinimumDelay = time.Minute

type groundingContractRecovery struct {
	Version       int
	ContextDigest string
	Round         int
	Token         string
	Failure       *processingGroundingFailure
}

func (p *Pipeline) contractRecoveryDelay(attempt int) time.Duration {
	return max(contractRecoveryMinimumDelay, p.groundingRetryDelay(max(1, attempt)))
}
func digestPresent(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// prepareContractRecovery never dispatches. Legacy zero-time holds first get a
// positive deadline; a due visit may resume only its original paid candidate.
func (p *Pipeline) prepareContractRecovery(key string, state *processingCandidate, retry time.Time) (bool, error) {
	if state.GroundingFailure == nil || state.GroundingFailure.Kind != "omission_evidence_contract" || !p.groundingFailureHeld(*state) {
		return false, nil
	}
	if state.ReviewHold || state.GroundingAcceptedDigest != "" || state.BriefYAML == "" || !digestPresent(state.GroundingFailure.RequestDigest) || state.GroundingAttemptCount < 1 {
		return false, fmt.Errorf("incomplete grounding contract checkpoint; retaining work")
	}
	if state.GroundingContractRecovery != nil && (state.GroundingContractRecovery.Version != contractRecoveryVersion || state.GroundingContractRecovery.ContextDigest != state.GroundingFailure.ContextDigest) {
		return false, fmt.Errorf("grounding recovery context changed; retaining work")
	}
	if state.GroundingContractRecovery == nil {
		state.GroundingContractRecovery = &groundingContractRecovery{Version: contractRecoveryVersion, ContextDigest: state.GroundingFailure.ContextDigest, Failure: state.GroundingFailure}
	}
	if retry.IsZero() {
		return false, p.saveCandidate(key, *state, time.Now().Add(p.contractRecoveryDelay(state.GroundingAttemptCount)))
	}
	if time.Now().Before(retry) {
		return false, nil
	}
	if state.GroundingDeferredReservation != "" {
		return false, fmt.Errorf("contract hold has unresolved grounding ownership; retaining work")
	}
	if state.GroundingAttemptCount >= p.maxGroundingAttempts {
		return false, p.completeCandidateSourceReview(key, *state, storage.SourceReviewGrounding, storage.SourceReviewOpen)
	}
	// The marker keeps the rejected check and context while the ordinary checker
	// runs again. Do not clear the durable attempt count for this same context.
	state.GroundingFailure = nil
	return true, p.saveCandidate(key, *state, time.Now().Add(p.contractRecoveryDelay(state.GroundingAttemptCount)))
}
