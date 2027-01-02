package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

const discoveryClaimStage = "discovery_claim_assessment_v1"

func safeDiscoveryDiagnosticSourceID(id string) string {
	const prefix = "public-web-social-search:"
	status, ok := strings.CutPrefix(id, prefix)
	if !ok || len(status) == 0 || len(status) > 32 {
		return "other"
	}
	for i := 0; i < len(status); i++ {
		if status[i] < '0' || status[i] > '9' {
			return "other"
		}
	}
	return id
}

type processingClaimAssessment struct {
	RequestDigest  string
	Outcome        string
	Attempts       int
	AcceptedDigest string `yaml:",omitempty"`
	BatchPending   bool   `yaml:",omitempty"`
}

// IsClaimAssessmentCheckpoint lets scheduling route pre-assembly checkpoints
// without paid prefetch. Unknown explicit stages and malformed saved work also
// stay on the normal, fail-closed processing path rather than buying new work.
func IsClaimAssessmentCheckpoint(payload string) bool {
	var state processingCandidate
	return yaml.Unmarshal([]byte(payload), &state) != nil || state.Stage != "" || state.ClaimAssessment != nil
}

func canonicalDiscoveryClaimExtraction(extraction *ExtractionResult) (*ExtractionResult, error) {
	// YAML checkpoints encode nil slices as empty lists. Use that durable
	// representation for the first request too, so a restart cannot change
	// null into [] and purchase the same semantic assessment a second time.
	raw, err := yaml.Marshal(extraction)
	if err != nil {
		return nil, err
	}
	var canonical ExtractionResult
	if err := yaml.Unmarshal(raw, &canonical); err != nil {
		return nil, err
	}
	return &canonical, nil
}

func (p *Pipeline) discoveryClaimRequestDigest(item scraper.RawItem, extraction *ExtractionResult) (string, error) {
	// Match CheckMergeDelta's model-facing serialization: trusted provenance
	// never enters JSON and cannot make a cached rejection appear changed.
	canonical, err := canonicalDiscoveryClaimExtraction(extraction)
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	var delta map[string]any
	if err := json.Unmarshal(encoded, &delta); err != nil {
		return "", err
	}
	rendered, err := yaml.Marshal(delta)
	if err != nil {
		return "", err
	}
	content := checkedSource(item)
	source := item.Title + "\n\n" + content
	if len(source) > maxSourceLen {
		source = truncateUTF8(source, maxSourceLen)
	}
	prompt := fmt.Sprintf("## Original Source Material\n%s\n\n## Generated Brief (YAML)\n%s\n\nAssess the supplied YAML according to the system instructions, with verbatim quotes for factual blockers.", source, rendered)
	request := groundingRequestDigest(item.Title, content, string(rendered), prompt, groundingClaimsSystem, claimGroundingReportSchema)
	// Cover complete evidence beyond prompt truncation, extraction and all
	// configured provider/model/policy identities, without delivery clocks.
	data, err := json.Marshal([]any{discoveryClaimStage, p.processingPolicyKey(), item.EvidenceRevision(), request})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

// The acceptance record binds the model-facing request and the pipeline-only
// provenance issued by its successful live checker. An outcome string alone
// cannot attest a saved extraction.
func (p *Pipeline) acceptedDiscoveryClaimDigest(state processingCandidate) string {
	canonical, err := canonicalDiscoveryClaimExtraction(state.Extraction)
	if err != nil {
		return ""
	}
	extraction, err := yaml.Marshal(canonical)
	if err != nil {
		return ""
	}
	data, _ := json.Marshal([]any{discoveryClaimStage, p.processingPolicyKey(), state.Item.EvidenceRevision(), state.ClaimAssessment.RequestDigest, string(extraction)})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func (p *Pipeline) acceptedDiscoveryClaimCurrent(state processingCandidate, digest string) bool {
	a := state.ClaimAssessment
	return a != nil && a.Outcome == "accepted" && a.Attempts > 0 && a.RequestDigest == digest &&
		a.AcceptedDigest != "" && p.currentCandidateEvidence(state) && a.AcceptedDigest == p.acceptedDiscoveryClaimDigest(state)
}

func (p *Pipeline) resumeDiscoveryClaim(ctx context.Context, key string, item scraper.RawItem, attemptID string, checkpoint storage.ProcessingCheckpoint, state processingCandidate) error {
	if state.Stage != discoveryClaimStage || state.ClaimAssessment == nil || state.Extraction == nil || state.Item.Discovery == nil {
		return fmt.Errorf("unrecognized or incomplete discovery claim checkpoint; retaining saved work")
	}
	switch state.ClaimAssessment.Outcome {
	case "pending", "unsupported", "transient", "accepted":
	default:
		return fmt.Errorf("unrecognized discovery claim outcome; retaining saved work")
	}
	if state.ReviewHold {
		return nil
	}
	if state.ClaimAssessment.Outcome == "unsupported" && (state.ClaimAssessment.BatchPending || state.ClaimAssessment.AcceptedDigest != "") {
		return fmt.Errorf("invalid unsupported claim checkpoint; retaining work")
	}
	refreshed, err := p.refreshSourceEvidence(ctx, item)
	if err != nil {
		return fmt.Errorf("claim source refresh unavailable; retaining assessment: %w", err)
	}
	freshObservation := refreshed
	sameEvidence := state.EvidenceKey == p.processingKey(refreshed)
	// A rotating search query is provenance, not a change to the post. Keep
	// the original assessment and its request identity only when every other
	// part of the saved and freshly fetched evidence is identical.
	queryOnlyCandidate := !sameEvidence && sameDiscoveryEvidenceExceptSearch(state.Item, refreshed)
	queryOnlyChange := queryOnlyCandidate
	if queryOnlyChange {
		refreshed = restoreDiscoverySearch(refreshed, state.Item)
		// The checkpoint must also attest to the saved evidence; do not reuse
		// a verdict from a stale, incomplete or corrupted checkpoint.
		queryOnlyChange = state.EvidenceKey == p.processingKey(refreshed)
	}
	if state.PolicyKey != p.processingPolicyKey() || (!sameEvidence && !queryOnlyChange) {
		// Report only fixed comparison categories. In particular, do not log
		// search snippets, source text, URLs, or guessable evidence hashes.
		if state.ClaimAssessment.Outcome == "unsupported" {
			saved, current := state.Item, freshObservation
			contentChanged, titleChanged := saved.Content != current.Content, saved.Title != current.Title
			searchChanged := current.Discovery == nil || saved.Discovery.DiscoveryURL != current.Discovery.DiscoveryURL || saved.Metadata["reference_url_social_001"] != current.Metadata["reference_url_social_001"]
			policyChanged := state.PolicyKey != p.processingPolicyKey()
			p.logger.Info("reassessing held discovery claim", "source_id", safeDiscoveryDiagnosticSourceID(item.SourceID),
				"content_changed", contentChanged, "title_changed", titleChanged,
				"search_provenance_changed", searchChanged,
				"other_evidence_possible", !sameEvidence && !queryOnlyCandidate && !titleChanged && !contentChanged && !policyChanged,
				"policy_changed", policyChanged,
				"saved_evidence_mismatch", queryOnlyCandidate && !queryOnlyChange && !policyChanged)
		}
		if err := p.db.DeleteProcessingCheckpoint(item.SourceID); err != nil {
			return err
		}
		// Restart from the delivery, not the already-enriched copy: social
		// enrichment prepends fetched context and is not idempotent.
		return p.processItem(ctx, item)
	}
	state.Item = refreshed
	state.AttemptID = attemptID
	digest, err := p.discoveryClaimRequestDigest(state.Item, state.Extraction)
	if err != nil {
		return err
	}
	if digest != state.ClaimAssessment.RequestDigest {
		if state.ClaimAssessment.Outcome == "unsupported" {
			p.logger.Info("held discovery claim request identity changed", "source_id", safeDiscoveryDiagnosticSourceID(item.SourceID))
		}
		state.ClaimAssessment = nil
		state.Issues = nil
	} else {
		if state.ClaimAssessment.Outcome == "unsupported" {
			if err := p.saveCandidate(key, state, checkpoint.RetryAt); err != nil {
				return err
			}
			return p.completeUnsupportedSource(key, state)
		}
		if (state.ClaimAssessment.Outcome != "accepted" || state.awaitsBrief()) && time.Now().Before(checkpoint.RetryAt) {
			if err := p.saveCandidate(key, state, checkpoint.RetryAt); err != nil {
				return err
			}
			p.logger.Info("reusing held discovery claim assessment", "source_id", item.SourceID, "stage", discoveryClaimStage, "outcome", state.ClaimAssessment.Outcome)
			return nil
		}
		// After a failed burst, RetryAt schedules a recovery probe, not a
		// permanent factual hold. Start a new bounded burst only when due.
		if state.ClaimAssessment.Attempts >= p.maxGroundingAttempts && !state.ClaimAssessment.BatchPending {
			state.ClaimAssessment.Attempts = 0
		}
	}
	routing, done, err := p.routePreExtraction(ctx, key, state)
	if done || err != nil {
		return err
	}
	state.PreCVEs, state.RebuildDraftID = routing.PreCVEs, routing.RebuildDraftID
	return p.finishExtractedItem(ctx, key, state, routing.Decision, routing.Entries)
}

// Reconstruct from freshly fetched evidence to avoid YAML's nil/empty
// collection conversions changing the old request identity.
func restoreDiscoverySearch(refreshed, saved scraper.RawItem) scraper.RawItem {
	discovery := *refreshed.Discovery
	discovery.DiscoveryURL = saved.Discovery.DiscoveryURL
	refreshed.Discovery = &discovery
	if refreshed.Metadata != nil {
		metadata := make(map[string]string, len(refreshed.Metadata))
		for k, v := range refreshed.Metadata {
			metadata[k] = v
		}
		if old, ok := saved.Metadata["reference_url_social_001"]; ok {
			metadata["reference_url_social_001"] = old
		} else {
			delete(metadata, "reference_url_social_001")
		}
		refreshed.Metadata = metadata
	}
	return refreshed
}

func sameDiscoveryEvidenceExceptSearch(a, b scraper.RawItem) bool {
	if a.Source != "public-web-social-search" || b.Source != a.Source || a.Discovery == nil || b.Discovery == nil {
		return false
	}
	normalize := func(item scraper.RawItem) scraper.RawItem {
		discovery := *item.Discovery
		discovery.DiscoveryURL = ""
		item.Discovery = &discovery
		if item.Metadata != nil {
			metadata := make(map[string]string, len(item.Metadata))
			for key, value := range item.Metadata {
				if key != "reference_url_social_001" {
					metadata[key] = value
				}
			}
			item.Metadata = metadata
		}
		// Checkpoints are YAML and can turn nil collections into empty ones.
		nilEmptyCollections(reflect.ValueOf(&item).Elem())
		return item
	}
	return normalize(a).EvidenceRevision() == normalize(b).EvidenceRevision()
}

func (p *Pipeline) discoveryClaimRetryDelay(attempt int) time.Duration {
	const recoveryDelay = time.Hour
	if attempt >= p.maxGroundingAttempts {
		return recoveryDelay
	}
	delay := max(p.retryBackoff, time.Minute)
	for n := 1; n < attempt && delay < recoveryDelay; n++ {
		delay = min(delay, recoveryDelay/2) * 2
	}
	return min(delay, recoveryDelay)
}

func (p *Pipeline) assessDiscoveryClaim(ctx context.Context, key string, state *processingCandidate) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	canonical, err := canonicalDiscoveryClaimExtraction(state.Extraction)
	if err != nil {
		return false, err
	}
	// Preserve the extraction pointer used by the continuation, including
	// pipeline-only provenance freshly issued by the live claim checker.
	*state.Extraction = *canonical
	digest, err := p.discoveryClaimRequestDigest(state.Item, state.Extraction)
	if err != nil {
		return false, err
	}
	if p.acceptedDiscoveryClaimCurrent(*state, digest) {
		return true, nil
	}
	if state.ClaimAssessment == nil || state.ClaimAssessment.RequestDigest != digest {
		state.ClaimAssessment = &processingClaimAssessment{RequestDigest: digest}
	}
	resumeBatch := state.ClaimAssessment.BatchPending && state.ClaimAssessment.Outcome == "pending" &&
		state.ClaimAssessment.Attempts > 0 && p.currentCandidateEvidence(*state)
	state.Stage = discoveryClaimStage
	state.ClaimAssessment.Outcome = "pending"
	state.ClaimAssessment.AcceptedDigest = ""
	if !resumeBatch {
		state.ClaimAssessment.Attempts++
	}
	state.ClaimAssessment.BatchPending = llm.StructuredBatchActive(ctx) || resumeBatch
	retryAt := time.Now().Add(p.discoveryClaimRetryDelay(state.ClaimAssessment.Attempts))
	// Reserve before the live checker: process death or persistence failure
	// cannot silently grant another immediate paid attempt on redelivery.
	if err := p.saveCandidate(key, *state, retryAt); err != nil {
		return false, fmt.Errorf("reserving discovery claim assessment: %w", err)
	}
	claimCtx := llm.WithBatchScope(llm.WithCallMetadata(ctx, llm.CallMetadata{Stage: "claim_evidence_grounding"}), fmt.Sprintf("claim:%s:%d", digest, state.ClaimAssessment.Attempts))
	delta, callErr := p.grounding.CheckMergeDelta(claimCtx, state.Item, state.Extraction)
	if callErr != nil {
		var pending *llm.PendingBatchError
		if errors.As(callErr, &pending) {
			state.ClaimAssessment.BatchPending = true
			return false, errors.Join(callErr, p.saveCandidate(key, *state, time.Time{}))
		}
		state.ClaimAssessment.BatchPending = false
		state.ClaimAssessment.Outcome = "transient"
		if saveErr := p.saveCandidate(key, *state, retryAt); saveErr != nil {
			return false, fmt.Errorf("saving discovery claim retry: %w", errors.Join(callErr, saveErr))
		}
		return false, fmt.Errorf("claim evidence grounding deferred: %w", callErr)
	}
	state.ClaimAssessment.BatchPending = false
	if !delta.Grounded {
		state.ClaimAssessment.Outcome = "unsupported"
		state.Issues = append([]string(nil), delta.Issues...)
		if err := p.saveCandidate(key, *state, time.Time{}); err != nil {
			return false, fmt.Errorf("saving unsupported discovery claim hold: %w", err)
		}
		state.PolicyKey = p.processingPolicyKey()
		if state.EvidenceKey == "" {
			state.EvidenceKey = p.processingKey(state.Item)
		}
		if err := p.completeUnsupportedSource(key, *state); err != nil {
			return false, err
		}
		p.logger.Info("completed unsupported discovery source assessment", "source_id", state.Item.SourceID, "stage", discoveryClaimStage, "error_class", "discovery_claim_unsupported", "request_digest", digest)
		return false, nil
	}
	state.ClaimAssessment.Outcome = "accepted"
	state.Issues = nil
	state.ClaimAssessment.AcceptedDigest = p.acceptedDiscoveryClaimDigest(*state)
	if err := p.saveCandidate(key, *state, time.Time{}); err != nil {
		return false, fmt.Errorf("saving accepted discovery claim: %w", err)
	}
	return true, nil
}
