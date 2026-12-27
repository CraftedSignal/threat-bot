package pipeline

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// releaseBoundRemediationRule is the one remediation policy shared by brief
// assembly, grounding, claim checks, repair and the machine-derived evidence
// below. When those stages disagreed, assembly wrote "upgrade to X" from
// "affected before X", the checker rejected it as unsupported, and after repair
// demanded the same fixed release again: most first-pass grounding failures on
// new CVE briefs were this oscillation. Keep every stage on this exact text.
const releaseBoundRemediationRule = `RELEASE-BOUND REMEDIATION: When a source bounds a product's affected releases with an exclusive upper release (for example "before X", "prior to X", "earlier than X", "< X", versionEndExcluding X, or a CVE record range with lessThan X), X is that product's fixed release for that range: "upgrade to X or later" and "fixed in X" are source-supported. A list such as "before X and Y" names one fixed release per release branch; keep each with its branch. This does not apply to inclusive bounds ("through X", "up to and including X", "X and earlier", "<= X", versionEndIncluding, lessThanOrEqual), to Git commit or original_commit_for_fix bounds, or when the source states that no fix is available; there, report remediation as unknown unless the source states it.`

// releaseBoundFix is the fixed release that releaseBoundRemediationRule derives
// from one exclusive affected range.
type releaseBoundFix struct {
	Fixed, Range string
}

// releaseLabel matches an upper bound that names a release with a qualifier
// the range grammar has no place for. A qualifier is an abbreviation written
// onto its number ("HF5", "SP3", "U3n", "R2.14", "Rel.160720") or the word
// Build before its number, and the release's full version, in numbers, may
// follow in brackets: "2026.4.1 HF5", "1.3.1 Build 261021 Rel.160720", "10.3
// HF1 (10.3.0.105)". Those are the forms CVE records use. A word that stands by
// itself describes the bound instead ("6.2.0 onwards", "2.0 inclusive", "5.0
// no fix") and is never read as part of a release.
//
// orLater is the one description that names a release all the same: a CNA
// that ends its exclusive bounds with it writes "lessThan": "6.2.0.0 or
// later" for "fixed in 6.2.0.0 or later".
var (
	releaseLabel = regexp.MustCompile(`(?i)^` + productVersionToken +
		`(?: (?:build \d{1,8}|[a-z]{1,6}\.?\d{1,8}(?:\.\d{1,8}){0,3})[a-z]?){0,3}` +
		`(?: \(\d{1,8}(?:\.\d{1,8}){2,5}\))?$`)
	orLater = regexp.MustCompile(`(?i)\s+or later$`)
)

// releaseNamed returns the release an exclusive upper bound names: a version
// the range renderer accepts, a release label, or the version before "or
// later".
func releaseNamed(bound string) (string, bool) {
	if exactProductVersion.MatchString(bound) || releaseLabel.MatchString(bound) {
		return bound, true
	}
	if version := orLater.ReplaceAllString(bound, ""); version != bound && exactProductVersion.MatchString(version) {
		return version, true
	}
	return "", false
}

func namesRelease(bound string) bool {
	_, ok := releaseNamed(bound)
	return ok
}

// exclusiveReleaseBounds returns the fixed release of each exclusive, literal
// release range in a CVE record's affected entry. A scope the range renderer
// cannot express (commit bounds, version changes, default-affected exceptions)
// derives nothing and keeps its applicability gap, unless all it cannot
// express is the release its bounds name.
func (e cnaAffectedEntry) exclusiveReleaseBounds() []releaseBoundFix {
	if _, ok := e.ranges(); !ok {
		return e.labelledReleaseBounds()
	}
	var out []releaseBoundFix
	for _, version := range e.Versions {
		below := strings.TrimSpace(version.LessThan)
		if below == "" || below == "*" || strings.TrimSpace(version.LessThanOrEqual) != "" {
			continue
		}
		rendered, ok := version.render()
		if !ok {
			continue
		}
		fix := releaseBoundFix{Fixed: below, Range: rendered}
		if !slices.Contains(out, fix) {
			out = append(out, fix)
		}
	}
	return out
}

// labelledReleaseBounds is exclusiveReleaseBounds for an entry the range
// renderer refuses only because an exclusive bound names its release in more
// than a version ("before 2026.4.1 HF5", "less than 6.2.0.0 or later"). That
// release is the fixed release all the same, and while it derived none the
// evidence called remediation unknown beside a rule that makes the bound the
// fix: the checker rejected "upgrade to" the release and then demanded it.
// Every version of the entry has to be an affected range that ends at an
// exclusive release. One row that is inclusive, unaffected or unreadable
// leaves a branch whose fix the entry does not state, and then nothing is
// derived. The range reads as prose, so nobody takes it for a scope a product
// entry can carry.
func (e cnaAffectedEntry) labelledReleaseBounds() []releaseBoundFix {
	switch strings.ToLower(strings.TrimSpace(e.DefaultStatus)) {
	case "", "unaffected", "unknown":
	default:
		return nil
	}
	if e.lowerBoundsLost() {
		return nil
	}
	var out []releaseBoundFix
	for _, version := range e.Versions {
		bound := strings.TrimSpace(version.LessThan)
		release, ok := releaseNamed(bound)
		if !ok || strings.TrimSpace(version.LessThanOrEqual) != "" {
			return nil
		}
		if _, ok := version.renderBound(namesRelease); !ok {
			return nil
		}
		from := strings.TrimSpace(version.Version)
		open := from == "0" || strings.EqualFold(from, unspecifiedLowerBound)
		// "Less than X or later" says that the versions before X are affected
		// only when nothing bounds the range from below.
		if release != bound && !open {
			return nil
		}
		affected := "before " + release
		if !open && from != bound {
			affected = "from " + from + ", " + affected
		}
		if fix := (releaseBoundFix{Fixed: release, Range: affected}); !slices.Contains(out, fix) {
			out = append(out, fix)
		}
	}
	return out
}

// derivedReleaseFixes returns the fixed releases the evidence lists for one
// affected entry. releaseBoundRemediationGuidance and the scope gap of the
// same entry both read it, so they cannot disagree about a fix.
func derivedReleaseFixes(entry cnaAffectedEntry, fact cnaSourceFact, primary primaryRecordFacts) []releaseBoundFix {
	if primary.Truncated || strings.TrimSpace(fact.CVEID) == "" || entry.hasUnaffectedVersions() && !endpointEntryUnambiguous(fact.CVEID, primary) {
		return nil
	}
	return entry.exclusiveReleaseBounds()
}

// releaseBoundRemediationGuidance states, for each CVE and product, the fixed
// releases the rule derives from the record's exclusive bounds. Assembly and
// grounding then read the same fact instead of each interpreting the bound.
func releaseBoundRemediationGuidance(primary primaryRecordFacts) string {
	if primary.Truncated {
		return ""
	}
	var lines []string
	branchScoped := false
	for _, fact := range primary.Included {
		if fact.Kind != "affected" || strings.TrimSpace(fact.CVEID) == "" {
			continue
		}
		var entry cnaAffectedEntry
		if json.Unmarshal([]byte(fact.Text), &entry) != nil {
			continue
		}
		if entry.hasUnaffectedVersions() {
			if !endpointEntryUnambiguous(fact.CVEID, primary) {
				continue
			}
			// A single open semver range has no narrower branch; Python
			// ranges and several independently fixed semver ranges do.
			if len(entry.Versions) == 0 || !strings.EqualFold(strings.TrimSpace(entry.Versions[0].VersionType), "semver") {
				branchScoped = true
			}
		}
		product := primaryFactScope(fact, entry, primary)
		fixes := derivedReleaseFixes(entry, fact, primary)
		if product == "" || len(fixes) == 0 {
			continue
		}
		if entry.hasUnaffectedVersions() && len(fixes) > 1 {
			branchScoped = true
		}
		parts := make([]string, len(fixes))
		for i, fix := range fixes {
			parts[i] = fix.Fixed + " (affected " + fix.Range + ")"
		}
		line := "- " + fact.CVEID + " / " + product + ": fixed release " + strings.Join(parts, "; ")
		if !slices.Contains(lines, line) {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	slices.Sort(lines)
	header := "Release-bound remediation (machine-derived from the exclusive affected bounds above under RELEASE-BOUND REMEDIATION; upgrading to a listed fixed release or later is source-supported). Apply each line only to its CVE and product:\n"
	if branchScoped {
		header = "Release-bound remediation (machine-derived from the exclusive affected bounds above under RELEASE-BOUND REMEDIATION). A listed release or later is supported only within the same release branch as its affected range; do not extend it to a different branch. Apply each line only to its CVE and product:\n"
	}
	return header + strings.Join(lines, "\n") + "\n"
}

// recordHasReleaseBoundFix reports whether any affected entry of a CVE record
// derives a fixed release, so its coverage note must not call remediation
// absent.
func recordHasReleaseBoundFix(facts []cnaSourceFact) bool {
	counts := affectedEntryCounts(facts)
	for _, fact := range facts {
		if fact.Kind != "affected" {
			continue
		}
		var entry cnaAffectedEntry
		if json.Unmarshal([]byte(fact.Text), &entry) == nil && (!entry.hasUnaffectedVersions() || counts[fact.CVEID] == 1) && len(entry.exclusiveReleaseBounds()) > 0 {
			return true
		}
	}
	return false
}

// Preserve existing coverage notes for already-renderable records even when
// unrelated fields were truncated; new mixed endpoints require complete input.
func recordHasLegacyReleaseBoundFix(facts []cnaSourceFact) bool {
	for _, fact := range facts {
		if fact.Kind != "affected" {
			continue
		}
		var entry cnaAffectedEntry
		if json.Unmarshal([]byte(fact.Text), &entry) == nil && !entry.hasUnaffectedVersions() && len(entry.exclusiveReleaseBounds()) > 0 {
			return true
		}
	}
	return false
}

func (e cnaAffectedEntry) hasUnaffectedVersions() bool {
	for _, v := range e.Versions {
		if strings.EqualFold(strings.TrimSpace(v.Status), "unaffected") {
			return true
		}
	}
	return false
}

func affectedEntryCounts(facts []cnaSourceFact) map[string]int {
	counts := make(map[string]int)
	for _, fact := range facts {
		if fact.Kind == "affected" {
			counts[fact.CVEID]++
		}
	}
	return counts
}

func hasIncompleteAffectedForCVE(facts []cnaSourceFact, cve string) bool {
	for _, fact := range facts {
		if fact.Kind == "affected" && fact.CVEID == cve {
			return true
		}
	}
	return false
}

func endpointEntryUnambiguous(cve string, primary primaryRecordFacts) bool {
	if cve == "" || primary.Truncated || hasIncompleteAffectedForCVE(primary.Incomplete, cve) {
		return false
	}
	if affectedEntryCounts(primary.Included)[cve] == 1 {
		return true
	}
	_, ok := completePrimaryPackages(cve, primary)
	return ok
}
