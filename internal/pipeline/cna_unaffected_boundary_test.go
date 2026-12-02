package pipeline

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// Matches the CNA affected entry for CVE-2026-132092. The production
// recheck rejected these exact source-supported releases as invented.
const django132092Affected = `{"vendor":"djangoproject","product":"Django","defaultStatus":"unaffected","versions":[{"status":"affected","version":"6.1","lessThan":"6.1.4","versionType":"python"},{"status":"unaffected","version":"6.1.4","versionType":"python"},{"status":"affected","version":"6.0","lessThan":"6.0.11","versionType":"python"},{"status":"unaffected","version":"6.0.11","versionType":"python"},{"status":"affected","version":"5.2","lessThan":"5.2.20","versionType":"python"},{"status":"unaffected","version":"5.2.20","versionType":"python"}]}`

func TestCNAExplicitUnaffectedEndpointsPreserveSourceRanges(t *testing.T) {
	var entry cnaAffectedEntry
	if err := json.Unmarshal([]byte(django132092Affected), &entry); err != nil {
		t.Fatal(err)
	}
	wantRanges := []string{">= 6.1, < 6.1.4", ">= 6.0, < 6.0.11", ">= 5.2, < 5.2.20"}
	if got, ok := entry.ranges(); !ok || !slices.Equal(got, wantRanges) {
		t.Fatalf("explicit unaffected endpoints lost affected ranges: %v %v", got, ok)
	}
	wantFixes := []releaseBoundFix{{Fixed: "6.1.4", Range: wantRanges[0]}, {Fixed: "6.0.11", Range: wantRanges[1]}, {Fixed: "5.2.20", Range: wantRanges[2]}}
	if got := entry.exclusiveReleaseBounds(); !slices.Equal(got, wantFixes) {
		t.Fatalf("explicit endpoint fixes = %v, want %v", got, wantFixes)
	}
	const cve = "CVE-2026-132092"
	var record cnaSourceRecord
	if err := json.Unmarshal([]byte(`{"affected":[`+django132092Affected+`]}`), &record); err != nil {
		t.Fatal(err)
	}
	facts, gap := record.sourceFacts(cve)
	if strings.Contains(gap, "usable remediation is not present") {
		t.Fatalf("coverage incorrectly denies supported fixed releases: %s", gap)
	}
	v := NewCVEVerifier(nil, nil)
	v.cache[cve] = &CVEMeta{Exists: true, Verification: CVEVerification{Status: "verified", Source: "cve_program"}, CachedAt: time.Now(), CNAChecked: true, CNAFacts: facts, CNAGap: gap}
	evidence := (&Pipeline{cveVerifier: v}).verifiedPrimaryEvidence([]string{cve})
	if !strings.Contains(evidence, "within the same release branch") {
		t.Fatalf("branch-scoped fixes need branch-scoped guidance: %s", evidence)
	}
	for _, fixed := range []string{"fixed release 6.1.4", "6.0.11", "5.2.20"} {
		if !strings.Contains(evidence, fixed) {
			t.Fatalf("primary evidence missing %q: %s", fixed, evidence)
		}
	}
	brief := "title: Django CVE-2026-132092\naffected_products: [Django]\n"
	gotProducts := renderedProducts(t, injectAffectedRanges(brief, scraper.RawItem{Source: "nvd"}, primaryRecordFacts{Included: facts}))
	wantProducts := []string{"Django (>= 6.1, < 6.1.4)", "Django (>= 6.0, < 6.0.11)", "Django (>= 5.2, < 5.2.20)"}
	if !slices.Equal(gotProducts, wantProducts) {
		t.Fatalf("source ranges not propagated: %q", gotProducts)
	}
}

func TestCNAEndpointGuidanceRequiresUnambiguousWholeRecord(t *testing.T) {
	const cve = "CVE-2026-132092"
	first := cnaSourceFact{CVEID: cve, Kind: "affected", Product: "Django", Text: django132092Affected}
	conflict := cnaSourceFact{CVEID: cve, Kind: "affected", Product: "Django", Text: `{"product":"Django","defaultStatus":"affected"}`}
	for name, primary := range map[string]primaryRecordFacts{
		"conflicting entry": {Included: []cnaSourceFact{first, conflict}},
		"incomplete record": {Included: []cnaSourceFact{first}, Incomplete: []cnaSourceFact{conflict}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := releaseBoundRemediationGuidance(primary); strings.Contains(got, "6.1.4") {
				t.Fatalf("derived fix despite incomplete or conflicting record: %s", got)
			}
			if got := primaryRecordRanges([]string{"Django"}, primary); len(got) != 0 {
				t.Fatalf("injected ranges despite incomplete or conflicting record: %v", got)
			}
			if gaps := unresolvedPrimaryScopeGaps(primary, nil); len(gaps) == 0 {
				t.Fatal("lost unresolved scope warning")
			}
			for _, product := range recordProducts(primary) {
				if product.name == "Django" && !product.unsafe {
					t.Fatal("ambiguous product was eligible for injection")
				}
			}
		})
	}
	if recordHasReleaseBoundFix([]cnaSourceFact{first, conflict}) {
		t.Fatal("conflicting record must not advertise endpoint-derived remediation")
	}
	var record cnaSourceRecord
	data := `{"affected":[` + django132092Affected + `,{"product":"` + strings.Repeat("x", maxCNAEvidenceBytes) + `"}]}`
	if err := json.Unmarshal([]byte(data), &record); err != nil {
		t.Fatal(err)
	}
	_, gap := record.sourceFacts(cve)
	if strings.Contains(gap, "fixed releases are only those derived") {
		t.Fatalf("truncated record advertised a derived fix: %s", gap)
	}
	legacy := `{"product":"Example","versions":[{"status":"affected","version":"0","lessThan":"2.0","versionType":"semver"}]}`
	if err := json.Unmarshal([]byte(`{"affected":[`+legacy+`,{"product":"`+strings.Repeat("x", maxCNAEvidenceBytes)+`"}]}`), &record); err != nil {
		t.Fatal(err)
	}
	_, gap = record.sourceFacts(cve)
	if !strings.Contains(gap, "fixed releases are only those derived") {
		t.Fatalf("unrelated truncated legacy evidence changed its coverage: %s", gap)
	}
}

func TestCNAEndpointRequiresDefaultUnaffected(t *testing.T) {
	for _, defaultStatus := range []string{"", "unknown", "affected"} {
		var entry cnaAffectedEntry
		if err := json.Unmarshal([]byte(django132092Affected), &entry); err != nil {
			t.Fatal(err)
		}
		entry.DefaultStatus = defaultStatus
		if ranges, ok := entry.ranges(); ok {
			t.Fatalf("default %q must not support branch remediation: %v", defaultStatus, ranges)
		}
	}
}

func TestCNAUnaffectedExceptionsStillFailClosed(t *testing.T) {
	for name, versions := range map[string]string{
		"within affected range":            `[{"version":"1.0","lessThan":"1.2","status":"affected","versionType":"python"},{"version":"1.1","status":"unaffected","versionType":"python"}]`,
		"overlapping affected ranges":      `[{"version":"1.0","lessThan":"1.2","status":"affected","versionType":"python"},{"version":"1.1","lessThan":"1.3","status":"affected","versionType":"python"},{"version":"1.2","status":"unaffected","versionType":"python"},{"version":"1.3","status":"unaffected","versionType":"python"}]`,
		"unknown status":                   `[{"version":"1.0","lessThan":"1.2","status":"affected","versionType":"python"},{"version":"1.2","status":"unaffected","versionType":"python"},{"version":"2.0","status":"unknown","versionType":"python"}]`,
		"range exception":                  `[{"version":"1.0","lessThan":"1.2","status":"affected","versionType":"python"},{"version":"1.2","lessThan":"1.3","status":"unaffected","versionType":"python"}]`,
		"different version types":          `[{"version":"1.0","lessThan":"1.2","status":"affected","versionType":"semver"},{"version":"1.2","status":"unaffected","versionType":"git"}]`,
		"inclusive endpoint":               `[{"version":"1.0","lessThanOrEqual":"1.2","status":"affected","versionType":"python"},{"version":"1.2","status":"unaffected","versionType":"python"}]`,
		"commit marker":                    `[{"version":"1.0","lessThan":"1.2","status":"affected","versionType":"original_commit_for_fix"},{"version":"1.2","status":"unaffected","versionType":"original_commit_for_fix"}]`,
		"multiple affected share a branch": `[{"version":"1.0","lessThan":"1.0.2","status":"affected","versionType":"python"},{"version":"1.0","lessThan":"1.0.3","status":"affected","versionType":"python"},{"version":"1.0.2","status":"unaffected","versionType":"python"}]`,
		"empty interval":                   `[{"version":"1.0","lessThan":"1.0.0","status":"affected","versionType":"python"},{"version":"1.0.0","status":"unaffected","versionType":"python"}]`,
		"reversed interval":                `[{"version":"2.0","lessThan":"1.0.3","status":"affected","versionType":"python"},{"version":"1.0.3","status":"unaffected","versionType":"python"}]`,
		"ambiguous branch spelling":        `[{"version":"1.00","lessThan":"1.00.3","status":"affected","versionType":"python"},{"version":"1.00.3","status":"unaffected","versionType":"python"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			var entry cnaAffectedEntry
			if err := json.Unmarshal([]byte(`{"product":"Widget","defaultStatus":"unaffected","versions":`+versions+`}`), &entry); err != nil {
				t.Fatal(err)
			}
			if ranges, ok := entry.ranges(); ok || len(entry.exclusiveReleaseBounds()) != 0 {
				t.Fatalf("ambiguous exception accepted: ranges=%v fixes=%v", ranges, entry.exclusiveReleaseBounds())
			}
		})
	}
}

// A conflicting whole record makes range scope ambiguous. Keep the existing
// grounding contract conservative: an omission quoting a mixed endpoint
// entry still blocks even if the brief contains the corresponding scope gap.
func TestCNAConflictingEndpointOmissionRemainsBlocking(t *testing.T) {
	const id = "CVE-2026-132092"
	first := cnaSourceFact{CVEID: id, Kind: "affected", Product: "Django", Text: django132092Affected}
	conflict := cnaSourceFact{CVEID: id, Kind: "affected", Product: "Django", Text: `{"product":"Django","defaultStatus":"affected"}`}
	primary := primaryRecordFacts{Included: []cnaSourceFact{first, conflict}}
	gaps := unresolvedPrimaryScopeGaps(primary, []string{"Django"})
	if len(gaps) == 0 {
		t.Fatal("missing ambiguous scope gap")
	}
	a, _ := json.Marshal(first)
	b, _ := json.Marshal(conflict)
	source := "Verified primary CVE evidence.\n" + string(a) + "\n" + string(b) + "\nOriginal source:\n"
	doc := map[string]any{"affected_products": []string{"Django"}, "source_assessment": map[string]any{"gaps": gaps}}
	issue := groundingIssue{Kind: groundingKindMaterialOmission, Field: "affected_products", Subject: "Django", SourceQuote: first.Text, Reason: "Missing the affected release ranges."}
	if _, exempt := primaryScopeGapRecorded(issue, source, doc); exempt {
		t.Fatal("conflicting version omission was suppressed")
	}
}
