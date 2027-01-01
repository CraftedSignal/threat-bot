package pipeline

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"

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
	if state.owner != nil {
		return state.owner.terminal("checker metadata requires technical review: "+kind+"/"+disposition, false)
	}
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
		if disposition == storage.SourceReviewOpen && state.Item.Discovery != nil && !state.Item.Discovery.ContextComplete {
			reason = storage.SourceReviewContextIncomplete
		}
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
	p.failures.Succeeded(itemPrefix + state.Item.SourceID)
	p.logger.Warn("source assessment completed for review", "source_id", state.Item.SourceID, "source_review_id", id, "disposition", disposition, "kind", kind)
	return nil
}

func (p *Pipeline) completeUnsupportedSource(key string, state processingCandidate) error {
	if err := p.validateUnsupportedSource(state); err != nil {
		return err
	}
	disposition := storage.SourceReviewNegative
	if !state.Item.Discovery.ContextComplete {
		disposition = storage.SourceReviewOpen
	}
	return p.completeCandidateSourceReview(key, state, storage.SourceReviewDiscovery, disposition)
}

func (p *Pipeline) validateUnsupportedSource(state processingCandidate) error {
	if err := validateUnsupportedSourceShape(state); err != nil {
		return err
	}
	if state.PolicyKey != p.processingPolicyKey() || state.EvidenceKey != p.processingKey(state.Item) {
		return fmt.Errorf("incomplete unsupported source assessment; retaining work")
	}
	digest, err := p.discoveryClaimRequestDigest(state.Item, state.Extraction)
	if err != nil {
		return err
	}
	if !digestPresent(state.ClaimAssessment.RequestDigest) || state.ClaimAssessment.RequestDigest != digest {
		return fmt.Errorf("unsupported source assessment request changed; retaining work")
	}
	return nil
}

func validateUnsupportedSourceShape(state processingCandidate) error {
	a := state.ClaimAssessment
	if state.Stage != discoveryClaimStage || a == nil || a.Outcome != "unsupported" || a.Attempts < 1 || a.BatchPending || a.AcceptedDigest != "" || state.Extraction == nil || state.Extraction.ClaimAssessment == nil || state.Item.Discovery == nil || state.ReviewHold || state.GroundingFailure != nil || len(state.Issues) == 0 {
		return fmt.Errorf("incomplete unsupported source assessment; retaining work")
	}
	return nil
}

func (p *Pipeline) currentDiscoveryReview(item scraper.RawItem) (*storage.SourceReviewReuse, error) {
	if item.Discovery == nil {
		return nil, nil
	}
	return p.db.CurrentSourceReviewReuse(item.SourceID, item.ContentRevision())
}

func (p *Pipeline) completedDiscoveryEvidence(item scraper.RawItem, binding *storage.SourceReviewReuse, refreshed bool) (bool, error) {
	canonical, reusable, err := canonicalDiscoveryReviewEvidence(item, binding, refreshed)
	if err != nil || !reusable {
		return false, err
	}
	if err := p.db.CompleteSourceReviewReuse(*binding, canonical.SourceID, canonical.Source, canonical.Title, canonical.ContentRevision(), canonical.EvidenceRevision()); err != nil {
		return true, err
	}
	p.failures.Succeeded(itemPrefix + canonical.SourceID)
	return true, nil
}

// A rotating discovery query is provenance, not a new factual input. Reuse an
// already completed assessment only for identical source evidence after
// removing that provenance. Genuine revised context follows ordinary processing.
// This proof is read-only so speculative batch planning cannot consume work.
// Only completedDiscoveryEvidence commits its current delivery with a CAS.
func canonicalDiscoveryReviewEvidence(item scraper.RawItem, binding *storage.SourceReviewReuse, refreshed bool) (scraper.RawItem, bool, error) {
	if item.Discovery == nil || binding == nil {
		return item, false, nil
	}
	r := binding.Review
	body, err := storage.DecodeSourceReview(r)
	if err != nil {
		return item, false, err
	}
	incomplete := body.Reason == storage.SourceReviewContextIncomplete && (r.Disposition == storage.SourceReviewOpen || r.Disposition == storage.SourceReviewClosed)
	negative := body.Reason == "source_claim_unsupported" && r.Disposition == storage.SourceReviewNegative
	if r.Kind != storage.SourceReviewDiscovery || (!incomplete && !negative) || (!refreshed && !incomplete) {
		return item, false, nil
	}
	var old processingCandidate
	if len(body.Candidate) > storage.SourceReviewMaxPayload || yaml.Unmarshal([]byte(body.Candidate), &old) != nil || old.Item.SourceID != item.SourceID || old.Item.Source != item.Source || old.AttemptID != r.AttemptID {
		return item, false, fmt.Errorf("completed source review candidate is invalid")
	}
	old.Item, err = sourceReviewEvidenceItem(r, body)
	if err != nil {
		return item, false, err
	}
	if err := validateUnsupportedSourceShape(old); err != nil {
		return item, false, err
	}
	// Creation attested to the then-current policy/request and exact checkpoint
	// CAS. Old prompts/providers are not retained, so their fingerprints cannot
	// be recomputed using today's configuration. The immutable archive binds
	// these original canonical keys; it never becomes a new factual verdict.
	for _, key := range []string{old.PolicyKey, old.EvidenceKey, r.InputKey, old.ClaimAssessment.RequestDigest} {
		if !digestPresent(key) || key != strings.ToLower(key) {
			return item, false, fmt.Errorf("completed source review fingerprint is invalid")
		}
	}
	if incomplete == old.Item.Discovery.ContextComplete {
		return item, false, fmt.Errorf("completed source review context disposition is invalid")
	}
	if sameDiscoveryEvidenceExceptSearch(old.Item, item) {
		item = restoreDiscoverySearch(item, old.Item)
		if item.EvidenceRevision() != r.EvidenceKey {
			return item, false, fmt.Errorf("completed source review canonical evidence changed")
		}
		return item, true, nil
	}
	return item, false, nil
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
