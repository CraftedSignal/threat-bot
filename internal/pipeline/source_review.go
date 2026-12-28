package pipeline

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// candidateCheckpoint is the same serialization saveCandidate owns. The
// archive CAS must bind these bytes, never accept whatever row a later read
// happens to find after this candidate was replaced.
func (p *Pipeline) candidateCheckpoint(key string, state processingCandidate) (storage.ProcessingCheckpoint, error) {
	state.PolicyKey = p.processingPolicyKey()
	if state.EvidenceKey == "" {
		state.EvidenceKey = p.processingKey(state.Item)
	}
	raw, err := yaml.Marshal(state)
	return storage.ProcessingCheckpoint{SourceID: state.Item.SourceID, InputKey: key, Payload: string(raw)}, err
}
func (p *Pipeline) completeCandidateSourceReview(key string, state processingCandidate, kind, disposition string) error {
	expected, err := p.candidateCheckpoint(key, state)
	if err != nil {
		return err
	}
	current, err := p.db.GetProcessingCheckpoint(state.Item.SourceID)
	if err != nil {
		return err
	}
	if current == nil || current.InputKey != expected.InputKey || current.Payload != expected.Payload {
		return fmt.Errorf("source review checkpoint changed; retaining work")
	}
	expected.RetryAt = current.RetryAt
	reason := "checker_metadata_unusable"
	if kind == storage.SourceReviewDiscovery {
		reason = "source_claim_unsupported"
	}
	body := storage.SourceReviewPayload{Version: storage.SourceReviewVersion, Kind: kind, SourceID: state.Item.SourceID, Source: state.Item.Source, Revision: state.Item.ContentRevision(), InputKey: key, AttemptID: state.AttemptID, Reason: reason, Subcode: "unknown", Candidate: expected.Payload}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	id := fmt.Sprintf("%x", sha256.Sum256(raw))
	review := storage.SourceReview{ID: id, SourceID: body.SourceID, Source: body.Source, Revision: body.Revision, InputKey: key, AttemptID: body.AttemptID, Payload: string(raw), PayloadSHA256: id, Kind: kind, Disposition: disposition}
	if err := p.db.CompleteSourceReview(review, expected, state.Item.Title, state.Item.EvidenceRevision()); err != nil {
		return err
	}
	p.logger.Warn("source assessment completed for review", "source_id", state.Item.SourceID, "source_review_id", id, "disposition", disposition, "kind", kind)
	return nil
}

func (p *Pipeline) completeUnsupportedSource(key string, state processingCandidate) error {
	a := state.ClaimAssessment
	if state.Stage != discoveryClaimStage || a == nil || a.Outcome != "unsupported" || a.Attempts < 1 || a.BatchPending || a.AcceptedDigest != "" || state.Extraction == nil || state.Extraction.ClaimAssessment == nil || state.Item.Discovery == nil || !state.Item.Discovery.ContextComplete || state.ReviewHold || state.GroundingFailure != nil || len(state.Issues) == 0 || state.PolicyKey != p.processingPolicyKey() || state.EvidenceKey != p.processingKey(state.Item) {
		return fmt.Errorf("incomplete unsupported source assessment; retaining work")
	}
	digest, err := p.discoveryClaimRequestDigest(state.Item, state.Extraction)
	if err != nil {
		return err
	}
	if !digestPresent(a.RequestDigest) || a.RequestDigest != digest {
		return fmt.Errorf("unsupported source assessment request changed; retaining work")
	}
	return p.completeCandidateSourceReview(key, state, storage.SourceReviewDiscovery, storage.SourceReviewNegative)
}

// A rotating discovery query is provenance, not a new factual input. Reuse an
// already completed negative only for identical source evidence after removing
// that provenance. Genuine revised source content follows ordinary processing.
func (p *Pipeline) completedDiscoveryEvidence(item scraper.RawItem) (scraper.RawItem, error) {
	if item.Discovery == nil {
		return item, nil
	}
	r, err := p.db.LatestNegativeSourceReview(item.SourceID)
	if err != nil || r == nil {
		return item, err
	}
	body, err := storage.DecodeSourceReview(*r)
	if err != nil {
		return item, err
	}
	var old processingCandidate
	if len(body.Candidate) > storage.SourceReviewMaxPayload || yaml.Unmarshal([]byte(body.Candidate), &old) != nil || old.Item.SourceID != item.SourceID || old.Item.Source != item.Source || old.ClaimAssessment == nil || old.ClaimAssessment.Outcome != "unsupported" {
		return item, fmt.Errorf("completed source review candidate is invalid")
	}
	if sameDiscoveryEvidenceExceptSearch(old.Item, item) {
		return restoreDiscoverySearch(item, old.Item), nil
	}
	return item, nil
}

// sourceReviewEvidenceItem restores only an immutable source observation. The
// archive may outlive processing policies; it is not a current factual verdict.
func sourceReviewEvidenceItem(r storage.SourceReview, body storage.SourceReviewPayload) (scraper.RawItem, error) {
	var state processingCandidate
	if len(body.Candidate) > storage.SourceReviewMaxPayload || yaml.Unmarshal([]byte(body.Candidate), &state) != nil ||
		state.Item.SourceID != r.SourceID || state.Item.Source != r.Source || state.AttemptID != r.AttemptID {
		return scraper.RawItem{}, fmt.Errorf("source review candidate identity is invalid")
	}
	item := state.Item
	if item.EvidenceRevision() != r.EvidenceKey || item.ContentRevision() != r.Revision {
		item = durableEvidenceItem(item)
		if item.EvidenceRevision() != r.EvidenceKey || item.ContentRevision() != r.Revision {
			return scraper.RawItem{}, fmt.Errorf("source review candidate evidence is invalid")
		}
	}
	return item, nil
}
