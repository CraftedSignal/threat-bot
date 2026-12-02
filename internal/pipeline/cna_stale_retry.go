package pipeline

import (
	"crypto/sha256"
	"fmt"
	"time"
)

// One retained production finding cited a misleading machine coverage note.
// This migration is deliberately restricted to the exact finding and exact
// verified affected record. It does not assert that the claim is grounded:
// the complete saved brief still requires a new grounding check.
const staleDjangoIssue = "recommendation: The source evidence explicitly states that the provided CNA evidence does not contain usable remediation and that fixed releases should not be inferred from the version bounds provided. (Upgrade to Django 6.1.4, 6.0.11, or 5.2.20 to address this vulnerability.)"
const staleDjangoAffectedDigest = "1fc443458c36221f14e7295c6fb2ad07cf4def30e48af5a790f1f313d776f7cd"
const cnaEndpointRecheckBudgetHold = "cna_endpoint_recheck_budget"

func hasStaleCNAFinding(state processingCandidate) bool {
	if state.Item.Source != "nvd" || state.Item.SourceID != "nvd:CVE-2026-132092" || !state.GroundingRecheckFailed {
		return false
	}
	for _, issue := range state.Issues {
		if issue == staleDjangoIssue {
			return true
		}
	}
	return false
}

func removeStaleCNAFinding(state *processingCandidate, primary primaryRecordFacts) bool {
	if !hasStaleCNAFinding(*state) || !matchesRetainedCNAEvidence(primary) {
		return false
	}
	var kept []string
	for _, issue := range state.Issues {
		if issue != staleDjangoIssue {
			kept = append(kept, issue)
		}
	}
	state.Issues = kept
	if len(kept) == 0 {
		state.GroundingRecheckFailed = false
	}
	return true
}

func matchesRetainedCNAEvidence(primary primaryRecordFacts) bool {
	if !endpointEntryUnambiguous("CVE-2026-132092", primary) {
		return false
	}
	matched := false
	for _, fact := range primary.Included {
		if fact.Kind == "affected" && fact.CVEID == "CVE-2026-132092" && fact.Product == "Django" && fmt.Sprintf("%x", sha256.Sum256([]byte(fact.Text))) == staleDjangoAffectedDigest {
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
