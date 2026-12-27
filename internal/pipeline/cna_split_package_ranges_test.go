package pipeline

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// Literal affected entries from the Argo incident. Package identities and
// independent expected intervals are retained rather than flattened together.
const argoV2Affected = `{"vendor":"argoproj","product":"argo-cd","defaultStatus":"unaffected","packageURL":"pkg:golang/github.com/argoproj/argo-cd/v2","versions":[{"version":"2.8.0","status":"affected","versionType":"semver","lessThanOrEqual":"2.14.21"}]}`
const argoV3Affected = `{"vendor":"argoproj","product":"argo-cd","defaultStatus":"unaffected","packageURL":"pkg:golang/github.com/argoproj/argo-cd/v3","versions":[{"version":"3.0.0","status":"affected","versionType":"semver","lessThan":"3.4.15"},{"version":"3.4.15","status":"unaffected","versionType":"semver"},{"version":"3.5.0","status":"affected","versionType":"semver","lessThan":"3.5.9"},{"version":"3.5.9","status":"unaffected","versionType":"semver"},{"version":"3.6.0","status":"affected","versionType":"semver","lessThan":"3.6.3"},{"version":"3.6.3","status":"unaffected","versionType":"semver"}]}`

func TestCNAPackageIdentitySurvivesPrimaryExtraction(t *testing.T) {
	var record cnaSourceRecord
	if err := json.Unmarshal([]byte(`{"affected":[`+argoV2Affected+`,`+argoV3Affected+`]}`), &record); err != nil {
		t.Fatal(err)
	}
	facts, _ := record.sourceFacts("CVE-2026-159537")
	if len(facts) != 2 || !strings.Contains(facts[0].Text, "pkg:golang/github.com/argoproj/argo-cd/v2") || !strings.Contains(facts[1].Text, "pkg:golang/github.com/argoproj/argo-cd/v3") {
		t.Fatalf("primary extraction discarded package identities: %+v", facts)
	}
	primary := primaryRecordFacts{Included: facts}
	if primaryRangeGuidance(primary) == "" || len(unresolvedPrimaryScopeGaps(primary, nil)) != 0 {
		t.Fatal("real extraction path still reports source intervals ambiguous")
	}
}

func TestSplitCNAPackageRangesKeepLiteralGuidanceAndClearOnlyMachineGap(t *testing.T) {
	const cve = "CVE-2026-159537"
	primary := primaryRecordFacts{Included: []cnaSourceFact{
		affectedFact(cve, "Argo CD", argoV2Affected),
		affectedFact(cve, "Argo CD", argoV3Affected),
	}}
	guidance := primaryRangeGuidance(primary)
	for _, want := range []string{"pkg:golang/github.com/argoproj/argo-cd/v2", "pkg:golang/github.com/argoproj/argo-cd/v3", ">= 2.8.0, <= 2.14.21", ">= 3.0.0, < 3.4.15", ">= 3.5.0, < 3.5.9", ">= 3.6.0, < 3.6.3"} {
		if !strings.Contains(guidance, want) {
			t.Errorf("complete package-scoped source interval missing %q:\n%s", want, guidance)
		}
	}
	gap := cve + " / Argo CD: " + scopeGapReasonFallback + ". " + scopeGapUnmapped + " " + scopeGapNoFix
	brief := "affected_products:\n  - Argo CD\nsource_assessment:\n  gaps:\n    - '" + gap + "'\n    - 'Obtain vendor confirmation before deployment.'\n"
	got := injectAffectedRanges(brief, scraper.RawItem{Source: "nvd"}, primary)
	if strings.Contains(got, scopeGapUnmapped) || !strings.Contains(got, "Obtain vendor confirmation before deployment.") {
		t.Fatalf("stale machine gap remained or editorial gap was removed:\n%s", got)
	}
	// Public product fields cannot express separate package identities. Keep
	// their conservative aggregate; the facts above retain the exact scope.
	if products := renderedProducts(t, got); len(products) != 1 || products[0] != "Argo CD" {
		t.Fatalf("separate packages were flattened into a product-wide scope: %v", products)
	}
}

// A later branch can be affected even after an earlier branch's fixed
// endpoint. The remediation must preserve those independently listed ranges.
func TestSplitSemverFixesStayWithinBranches(t *testing.T) {
	primary := primaryRecordFacts{Included: []cnaSourceFact{
		affectedFact("CVE-2026-159537", "Argo CD", argoV2Affected),
		affectedFact("CVE-2026-159537", "Argo CD", argoV3Affected),
	}}
	guidance := releaseBoundRemediationGuidance(primary)
	if !strings.Contains(guidance, "within the same release branch") {
		t.Fatalf("fixed 3.4.15 does not make affected 3.5.0 or 3.6.0 safe:\n%s", guidance)
	}
	for _, fix := range []string{"3.4.15", "3.5.9", "3.6.3"} {
		if !strings.Contains(guidance, fix) {
			t.Errorf("missing explicit fixed endpoint %s", fix)
		}
	}
}

func TestSplitCNAPackageRangesRejectIncompleteOrUnidentifiedPackages(t *testing.T) {
	for _, tc := range []struct {
		name, second string
		truncated    bool
		incomplete   bool
	}{
		{"same package", strings.ReplaceAll(argoV3Affected, "/v3\"", "/v2\""), false, false},
		{"missing package", strings.ReplaceAll(argoV3Affected, `"packageURL":"pkg:golang/github.com/argoproj/argo-cd/v3",`, ""), false, false},
		{"unsupported identity", strings.ReplaceAll(argoV3Affected, "pkg:golang/", "pkg:unknown/"), false, false},
		{"noncanonical identity", strings.ReplaceAll(argoV3Affected, "argo-cd/v3", "argo-cd/../argo-cd/v3"), false, false},
		{"truncated", argoV3Affected, true, false},
		{"withheld entry", argoV3Affected, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary := primaryRecordFacts{Included: []cnaSourceFact{
				affectedFact("CVE-2026-159537", "Argo CD", argoV2Affected),
				affectedFact("CVE-2026-159537", "Argo CD", tc.second),
			}, Truncated: tc.truncated}
			if tc.incomplete {
				primary.Incomplete = []cnaSourceFact{affectedFact("CVE-2026-159537", "Argo CD", argoV3Affected)}
			}
			if endpointEntryUnambiguous("CVE-2026-159537", primary) || primaryRangeGuidance(primary) != "" {
				t.Fatal("incomplete or unidentified package scope was accepted")
			}
		})
	}
}

func TestSeveralSemverEndpointsRequireCompleteDisjointIntervals(t *testing.T) {
	for _, tc := range []struct {
		name, record string
		valid        bool
	}{
		{"source branches", argoV3Affected, true},
		{"overlap", strings.ReplaceAll(argoV3Affected, `"version":"3.5.0"`, `"version":"3.4.0"`), false},
		{"missing endpoint", strings.ReplaceAll(argoV3Affected, `,{"version":"3.5.9","status":"unaffected","versionType":"semver"}`, ""), false},
		{"duplicate endpoint", strings.ReplaceAll(argoV3Affected, `"version":"3.5.9","status":"unaffected"`, `"version":"3.4.15","status":"unaffected"`), false},
		{"inclusive endpoint", strings.ReplaceAll(argoV3Affected, `"lessThan":"3.5.9"`, `"lessThanOrEqual":"3.5.9"`), false},
		{"empty interval", strings.ReplaceAll(argoV3Affected, `"version":"3.5.0"`, `"version":"3.5.9"`), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var entry cnaAffectedEntry
			if err := json.Unmarshal([]byte(tc.record), &entry); err != nil {
				t.Fatal(err)
			}
			_, valid := entry.ranges()
			if valid != tc.valid {
				t.Fatalf("literal interval interpretation valid=%v want=%v", valid, tc.valid)
			}
		})
	}
}
