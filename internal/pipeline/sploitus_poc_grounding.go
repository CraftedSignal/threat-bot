package pipeline

import (
	"fmt"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"gopkg.in/yaml.v3"
)

const sploitusSyntheticWorkability = "The availability of a working exploit significantly elevates the risk for unpatched systems."
const sploitusPoCRecheckBudgetHold = "sploitus_poc_recheck_budget"

// sploitusCVEListing recognizes only the exact bare-CVE feed template. It
// doesn't attest that the linked exploit works or was used in attacks.
func sploitusCVEListing(item scraper.RawItem) (string, string, string, bool) {
	if item.Source != "sploitus" || strings.TrimSpace(item.URL) == "" {
		return "", "", "", false
	}
	ids := sourceCVEPattern.FindAllString(item.Title, -1)
	if len(ids) != 1 {
		return "", "", "", false
	}
	id := strings.ToUpper(ids[0])
	title := strings.TrimSpace(item.Title)
	if !strings.EqualFold(title, id) && !strings.EqualFold(title, id+"-PoC") {
		return "", "", "", false
	}
	prefix := fmt.Sprintf("A public exploit or PoC has been published on Sploitus for **%s**.\n\n- CVE: %s\n- Source: %s\n\n%s", id, id, item.URL, sploitusSyntheticWorkability)
	if item.Content == prefix {
		return id, prefix, "", true
	}
	const separator = "\n\n---\n\n"
	if strings.HasPrefix(item.Content, prefix+separator) {
		return id, prefix, strings.TrimPrefix(item.Content, prefix), true
	}
	return "", "", "", false
}

// sploitusGroundingItem removes a scraper-written assertion about workability
// from model-facing fact checks, without changing source revision identities.
// Any separately fetched evidence after the separator stays untouched.
func sploitusGroundingItem(item scraper.RawItem) scraper.RawItem {
	_, prefix, suffix, ok := sploitusCVEListing(item)
	if !ok {
		return item
	}
	item.Content = strings.TrimSuffix(prefix, sploitusSyntheticWorkability) + "This listing alone does not establish exploit workability or use in attacks; both are unverified by the listing." + suffix
	return item
}

// groundingViewForItem exposes the already-published PoC flag only when it is
// bound to the exact single-CVE tracker report. It does not expose exploited
// or treat the listing as independent confirmation. Other fields and findings
// retain the same grounding treatment.
func groundingViewForItem(briefYAML string, item scraper.RawItem) string {
	view := groundingView(briefYAML, item.URL)
	id, _, _, ok := sploitusCVEListing(item)
	if !ok {
		return view
	}
	original := parseBriefFrontmatter(briefYAML)
	present, _ := original["has_poc"].(bool)
	targets := groundingTargetCVEs(original)
	if !present || len(targets) != 1 || !targets[id] {
		return view
	}
	// An identifier in a nested field may be missed by target enumeration.
	// Do not imply the flag applies to any other CVE anywhere in the brief.
	for _, mentioned := range sourceCVEPattern.FindAllString(briefYAML, -1) {
		if !strings.EqualFold(mentioned, id) {
			return view
		}
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(view), &doc); err != nil || doc == nil {
		return view
	}
	doc["has_poc"] = true
	encoded, err := yaml.Marshal(doc)
	if err != nil {
		return view
	}
	return string(encoded)
}

// removeStaleSploitusPoCOmission recognizes the exact false omission observed
// in production. The previously rejected candidate is checked again against
// the sanitized evidence; no other findings or retry counters are removed.
func removeStaleSploitusPoCOmission(state *processingCandidate) bool {
	if !state.GroundingRecheckFailed {
		return false
	}
	view := parseBriefFrontmatter(groundingViewForItem(state.BriefYAML, state.Item))
	if present, _ := view["has_poc"].(bool); !present {
		return false
	}
	id, _, _, ok := sploitusCVEListing(state.Item)
	if !ok {
		return false
	}
	want := fmt.Sprintf("exploitation_evidence: missing source-supported fact for %s: The brief fails to document that a public proof-of-concept (PoC) exploit exists for this vulnerability, which is substantiated by multiple sections of the provided source evidence. (source: A public exploit or PoC has been published on Sploitus for **%s**.)", id, id)
	kept := make([]string, 0, len(state.Issues))
	removed := false
	for _, issue := range state.Issues {
		if issue == want {
			removed = true
			continue
		}
		kept = append(kept, issue)
	}
	if removed {
		state.Issues = kept
		if len(kept) == 0 {
			state.GroundingRecheckFailed = false
		}
	}
	return removed
}

// Exhausted candidates must not be published or marked seen without a fresh
// check, and must not buy repeated work or reset their existing budget.
func (p *Pipeline) holdSploitusPoCRecheckBudget(key string, state *processingCandidate) error {
	detail := "source-reported PoC requires a fresh grounding check, but the existing retry budget is exhausted"
	state.GroundingFailure = &processingGroundingFailure{Kind: sploitusPoCRecheckBudgetHold, Detail: detail}
	state.GroundingFailure.EvidenceDigest = p.groundingFailureEvidenceDigest(*state)
	state.GroundingFailure.ContextDigest = p.groundingFailureContextDigest(*state)
	if err := p.saveCandidate(key, *state, time.Time{}); err != nil {
		return fmt.Errorf("saving Sploitus PoC recheck hold: %w", err)
	}
	p.logger.Warn("holding Sploitus PoC recheck after retry budget", "source_id", state.Item.SourceID)
	return durableGroundingHoldError{err: fmt.Errorf("%s", detail)}
}
