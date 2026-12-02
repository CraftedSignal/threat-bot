package pipeline

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// One retained production finding cited a misleading machine coverage note.
// This migration is deliberately restricted to the exact finding and exact
// verified affected record. It does not assert that the claim is grounded:
// the complete saved brief still requires a new grounding check.
const staleDjangoIssue = "recommendation: The source evidence explicitly states that the provided CNA evidence does not contain usable remediation and that fixed releases should not be inferred from the version bounds provided. (Upgrade to Django 6.1.4, 6.0.11, or 5.2.20 to address this vulnerability.)"
const staleDjangoAffectedDigest = "1fc443458c36221f14e7295c6fb2ad07cf4def30e48af5a790f1f313d776f7cd"
const cnaEndpointRecheckBudgetHold = "cna_endpoint_recheck_budget"

type staleCNAFinding struct {
	cve, product, affectedDigest, issue string
}

// Match only observed retained findings and their exact primary evidence.
// This does not bypass the grounding check or reset the existing budget.
var staleCNAFindings = map[string]staleCNAFinding{
	"nvd:CVE-2026-132092": {"CVE-2026-132092", "Django", staleDjangoAffectedDigest, staleDjangoIssue},
	"nvd:CVE-2026-142153": {"CVE-2026-142153", "CodeIgniter4", "204e8b58add11b2e63f105f6f9befe9e882ff12f0bb75e24cb46a9c109805200", "Recommendation: The source explicitly states that usable remediation is not present in the retained CNA evidence, and the source_assessment.gaps field explicitly warns against inferring a fixed release for this product and CVE. (Upgrade to CodeIgniter4 version 4.7.5 or later to address this vulnerability.)"},
	"nvd:CVE-2026-142154": {"CVE-2026-142154", "CodeIgniter4", "204e8b58add11b2e63f105f6f9befe9e882ff12f0bb75e24cb46a9c109805200", "Recommendation: The source material explicitly states that usable remediation is not present in the CNA evidence, and the brief's source_assessment.gaps acknowledges that the supplied primary record cannot be mapped to a fixed release. Recommending a specific version upgrade contradicts the source's assessment of uncertainty. (Upgrade to CodeIgniter4 4.7.5 or later.)"},
	"nvd:CVE-2026-142155": {"CVE-2026-142155", "CodeIgniter4", "204e8b58add11b2e63f105f6f9befe9e882ff12f0bb75e24cb46a9c109805200", "Recommendation: The source material explicitly states in the source_assessment section that the provided primary record cannot be safely mapped to release-version ranges and that a fixed release should not be inferred from the bounds. (Upgrade to CodeIgniter4 version 4.7.5 or later.)"},
}

func hasStaleCNAFinding(state processingCandidate) bool {
	finding, known := staleCNAFindings[state.Item.SourceID]
	if state.Item.Source != "nvd" || !known || !state.GroundingRecheckFailed {
		return false
	}
	for _, issue := range state.Issues {
		if issue == finding.issue {
			return true
		}
	}
	return false
}

func removeStaleCNAFinding(state *processingCandidate, primary primaryRecordFacts) bool {
	if !hasStaleCNAFinding(*state) || !matchesRetainedCNAEvidence(state.Item.SourceID, primary) {
		return false
	}
	brief, ok := removeResolvedCNAMachineGap(state.BriefYAML, staleCNAFindings[state.Item.SourceID])
	if !ok {
		return false
	}
	state.BriefYAML = brief
	var kept []string
	for _, issue := range state.Issues {
		if issue != staleCNAFindings[state.Item.SourceID].issue {
			kept = append(kept, issue)
		}
	}
	state.Issues = kept
	if len(kept) == 0 {
		state.GroundingRecheckFailed = false
	}
	return true
}

// Clear only this pipeline's exact obsolete scope warning after the matching
// primary record has been verified again. Preserve other editorial gaps.
func removeResolvedCNAMachineGap(brief string, finding staleCNAFinding) (string, bool) {
	if brief == "" {
		return brief, true
	}
	var doc map[string]any
	if yaml.Unmarshal([]byte(brief), &doc) != nil {
		return brief, false
	}
	assessment, ok := doc["source_assessment"].(map[string]any)
	if !ok {
		return brief, true
	}
	current := finding.cve + " / " + finding.product + ": status or bounds that require interpretation. The supplied primary record cannot be mapped safely to release-version ranges; verify the installed branch against current vendor guidance. Do not infer a fixed release from these bounds; a fixed release may be reported when the supplied source explicitly states it for this product and CVE."
	legacy := strings.Replace(current, "Do not infer a fixed release from these bounds; a fixed release may be reported when the supplied source explicitly states it for this product and CVE.", "Do not infer a fixed release from this record.", 1)
	prior, ok := assessment["gaps"].([]any)
	if !ok {
		return brief, true
	}
	kept := make([]any, 0, len(prior))
	for _, gap := range prior {
		text, isString := gap.(string)
		if !isString || text != current && text != legacy {
			kept = append(kept, gap)
		}
	}
	if len(kept) == len(prior) {
		return brief, true
	}
	assessment["gaps"] = kept
	encoded, err := yaml.Marshal(doc)
	if err != nil {
		return brief, false
	}
	return string(encoded), true
}

func matchesRetainedCNAEvidence(sourceID string, primary primaryRecordFacts) bool {
	finding, known := staleCNAFindings[sourceID]
	if !known || !endpointEntryUnambiguous(finding.cve, primary) {
		return false
	}
	matched := false
	for _, fact := range primary.Included {
		if fact.Kind == "affected" && fact.CVEID == finding.cve && fact.Product == finding.product && fmt.Sprintf("%x", sha256.Sum256([]byte(fact.Text))) == finding.affectedDigest {
			matched = true
		}
	}
	return matched
}

func (p *Pipeline) holdCNAEndpointRecheckBudget(key string, state *processingCandidate) error {
	detail := "corrected CNA evidence requires a fresh grounding check, but the existing retry budget is exhausted"
	state.GroundingFailure = &processingGroundingFailure{Kind: cnaEndpointRecheckBudgetHold, Detail: detail}
	state.GroundingFailure.EvidenceDigest = p.groundingFailureEvidenceDigest(*state)
	state.GroundingFailure.ContextDigest = p.groundingFailureContextDigest(*state)
	if err := p.saveCandidate(key, *state, time.Time{}); err != nil {
		return fmt.Errorf("saving CNA recheck hold: %w", err)
	}
	return durableGroundingHoldError{err: fmt.Errorf("%s", detail)}
}
