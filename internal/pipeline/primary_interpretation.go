package pipeline

import (
	"slices"
	"strings"
)

const unknownRemediationCoverage = "unknown: usable remediation is not present in retained CNA evidence; this does not establish the absence of a fixed release"
const releaseBoundCoverage = "no solution text in retained CNA evidence; fixed releases are only those derived from exclusive affected bounds under release-bound remediation, and remediation for other ranges is unknown"

// Coverage is pipeline bookkeeping, not a vendor assertion that a fix does
// not exist. Reconcile only our exact old note against this record's current,
// completely retained facts. Cached metadata must not contradict a derived fix.
func currentPrimaryCoverage(gap string, primary primaryRecordFacts) string {
	if gap != unknownRemediationCoverage || primary.Truncated || len(primary.Incomplete) > 0 {
		return gap
	}
	if releaseBoundRemediationGuidance(primary) != "" {
		return releaseBoundCoverage
	}
	return gap
}

// The same conservative interpreter owns product injection and the meaning
// of raw CNA bounds shown to the writer, checker and repair. Keep its explicit
// result beside the raw facts rather than asking each model to reinterpret it.
func primaryRangeGuidance(primary primaryRecordFacts) string {
	var lines []string
	for _, product := range recordProducts(primary) {
		if product.unsafe || len(product.ranges) == 0 {
			continue
		}
		if product.disagree {
			if len(product.cves) != 1 {
				continue
			}
			if packages, ok := completePrimaryPackages(product.cves[0], primary); ok {
				for _, p := range packages {
					if scopeProductKey(primaryFactProduct(p.fact, p.entry)) == scopeProductKey(product.name) {
						lines = append(lines, "- "+p.fact.CVEID+" / "+p.scope()+": affected releases "+strings.Join(p.ranges, "; "))
					}
				}
			}
			continue
		}
		for _, cve := range product.cves {
			lines = append(lines, "- "+cve+" / "+product.name+": affected releases "+strings.Join(product.ranges, "; "))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	slices.Sort(lines)
	return "Affected release interpretation (machine-derived literally from the complete affected entries above; inclusive and exclusive bounds retain their meaning). Apply each line only to its CVE and product:\n" + strings.Join(lines, "\n") + "\n"
}
