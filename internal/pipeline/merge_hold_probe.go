package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

var errMergeHeldDeltaSame = errors.New("held merge delta unchanged")
var errMergeHeldDeltaChanged = errors.New("held merge delta changed")
var errMergeHeldCacheMiss = errors.New("held merge relevance cache miss")

type heldMergeProbeKey struct{}
type heldMergeProbe struct{ digest string }

// Relevance and grounding can mutate nested claim provenance. Preserve the
// original prompt input independently of those mutable pipeline structures.
func cloneMergeProbeExtraction(in *ExtractionResult) *ExtractionResult {
	if in == nil {
		return nil
	}
	out := cloneExtraction(in)
	for i := range out.ChainedCVEs {
		out.ChainedCVEs[i] = append([]string(nil), in.ChainedCVEs[i]...)
	}
	if in.ClaimAssessment != nil {
		a := *in.ClaimAssessment
		a.Gaps = append([]string(nil), a.Gaps...)
		a.EstablishedFacts = append([]string(nil), a.EstablishedFacts...)
		a.Evidence = append([]ClaimEvidence(nil), a.Evidence...)
		for i := range a.Evidence {
			if a.Evidence[i].Provenance != nil {
				p := *a.Evidence[i].Provenance
				a.Evidence[i].Provenance = &p
			}
		}
		out.ClaimAssessment = &a
	}
	return out
}

// Compare all serialized evidence, including unknown fields. saveCandidate
// adds only these two keys to its copy before serializing the checkpoint.
func sameHeldMergeEvidence(checkpoint, review string) bool {
	var a, b map[string]any
	if yaml.Unmarshal([]byte(checkpoint), &a) != nil || yaml.Unmarshal([]byte(review), &b) != nil || a == nil || b == nil {
		return false
	}
	for _, key := range []string{"policykey", "evidencekey"} {
		expected, ok := a[key].(string)
		if !ok || expected == "" {
			return false
		}
		if value, exists := b[key]; exists {
			observed, ok := value.(string)
			if !ok || (observed != "" && observed != expected) {
				return false
			}
		}
		delete(a, key)
		delete(b, key)
	}
	return reflect.DeepEqual(a, b)
}

// A semantic input identity, not a captured provider wire. Bump this contract
// when provider structured-generation settings or checker validation change.
func (p *Pipeline) mergeRejectedDigest(item scraper.RawItem, delta *ExtractionResult) (string, error) {
	data, err := json.Marshal([]any{"merge-rejection-semantic-v1-vertex-structured-65536", p.processingKey(item), item.ContentRevision(), delta, groundingClaimsSystem, nvdMergeGroundingClaimsSystem, claimGroundingReportSchema, maxSourceLen})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

// Recompute normal relevance and the applied delta without changing the saved
// hold. A concurrent replay can delete that hold; this path never recreates it.
func (p *Pipeline) preserveHeldMerge(ctx context.Context, item scraper.RawItem, state processingCandidate, cp storage.ProcessingCheckpoint) (bool, error) {
	raw, reason, visible, err := p.db.PipelineQuarantineEvidence(item.SourceID)
	if err != nil {
		return false, err
	}
	if !visible || !strings.Contains(reason, "merge into canonical draft "+state.MergeDraftID+" held for editorial review") || !sameHeldMergeEvidence(cp.Payload, raw) {
		return false, nil
	}
	draft, err := p.db.GetDraft(state.MergeDraftID)
	if err != nil {
		return false, err
	}
	if draft == nil || draft.Status == storage.StatusRejected {
		return false, nil
	}
	var fm map[string]any
	if err = yaml.Unmarshal([]byte(draft.BriefYAML), &fm); err != nil {
		return false, err
	}
	// An authoritative roundup merge normalizes only its local YAML map before
	// the digest check. Other umbrella paths may write or require new relevance.
	vendor := roundupVendorFromFrontmatter(fm)
	if campaignFamilyFromFrontmatter(fm) != "" || (vendor != "" && !isVendorAuthoritativeSource(item.Source, item.URL, vendor)) {
		return false, nil
	}
	probeCtx := context.WithValue(ctx, heldMergeProbeKey{}, heldMergeProbe{digest: state.MergeRejectedDigest})
	err = p.unionIntoDraft(probeCtx, state.MergeDraftID, cloneMergeProbeExtraction(state.MergeOriginalExtraction), item)
	if errors.Is(err, errMergeHeldDeltaChanged) || errors.Is(err, errMergeHeldCacheMiss) || errors.Is(err, errMergeNotRelevant) || errors.Is(err, errNonAuthoritativeRoundupSource) {
		return false, nil
	}
	if !errors.Is(err, errMergeHeldDeltaSame) {
		if err == nil {
			return false, fmt.Errorf("held merge probe unexpectedly wrote")
		}
		return false, err
	}
	current, err := p.db.GetProcessingCheckpoint(item.SourceID)
	if err != nil {
		return false, err
	}
	if current == nil || *current != cp {
		return false, fmt.Errorf("held merge checkpoint changed")
	}
	lastRaw, lastReason, visible, err := p.db.PipelineQuarantineEvidence(item.SourceID)
	if err != nil {
		return false, err
	}
	if !visible || lastRaw != raw || lastReason != reason {
		return false, nil
	}
	return true, nil
}
