package pipeline

import (
	"strings"
	"testing"
)

const interpretedCVE = "CVE-2099-8001"
const interpretedAffected = `{"product":"Widget","versions":[{"version":"2.8.0","lessThanOrEqual":"2.14.21","versionType":"semver","status":"affected"}]}`

func TestCurrentPrimaryEvidenceReconcilesCachedCoverage(t *testing.T) {
	const stale = "unknown: usable remediation is not present in retained CNA evidence; this does not establish the absence of a fixed release"
	v := NewCVEVerifier(nil, nil)
	v.cache[interpretedCVE] = &CVEMeta{Exists: true, Verification: CVEVerification{Status: "verified"}, CNAFacts: []cnaSourceFact{{CVEID: interpretedCVE, Product: "Widget", Kind: "affected", Text: strings.Replace(interpretedAffected, `"lessThanOrEqual"`, `"lessThan"`, 1)}}, CNAGap: stale}
	got := (&Pipeline{cveVerifier: v}).verifiedPrimaryEvidence([]string{interpretedCVE})
	if strings.Contains(got, stale) || !strings.Contains(got, "fixed release 2.14.21") {
		t.Fatalf("cached bookkeeping contradicts the current derived fix:\n%s", got)
	}
	if !strings.Contains(got, "Widget: affected releases >= 2.8.0, < 2.14.21") {
		t.Fatalf("the writer and checker have to reinterpret raw bounds:\n%s", got)
	}
	// This is an actual source warning, not one of our old machine notes.
	v.cache[interpretedCVE].CNAGap = "Vendor confirmation of remediation is unavailable."
	got = (&Pipeline{cveVerifier: v}).verifiedPrimaryEvidence([]string{interpretedCVE})
	if !strings.Contains(got, "Vendor confirmation of remediation is unavailable.") {
		t.Fatal("an unrelated source warning was removed")
	}
}
