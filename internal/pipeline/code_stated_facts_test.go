package pipeline

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"gopkg.in/yaml.v3"
)

// What the pipeline writes or derives itself has to agree with itself, or the
// checker rejects a brief in one round for the claim it demands in the next
// and the item ends in quarantine. The ways that went wrong in production:
//
//   - the members of a product line contain each other's names ("Widget",
//     "Widget Advanced"), every one counted as ambiguous, none got its scope
//     gap, and the range the checker asked for could never be supplied;
//   - an exclusive bound that is a release label ("before 2031.4.1 HF5") gave
//     no fixed release, so the evidence said "do not infer a fixed release" and
//     "remediation unknown" next to a rule that makes the label the fix;
//   - a lower bound of "unspecified", the CVE 4 conversion of "<", was not read
//     as open, with the same result;
//   - a retained brief kept the old gap wording beside the new one;
//   - a KEV item never named the catalog page, so the brief that attributed
//     exploitation to the catalog was rejected for an attribution its source
//     lacks, by a check on a URL the pipeline writes itself.
//
// And the ways a fix for those could go wrong:
//
//   - a bound that is prose ("6.2.0.0 or later"), a URL, a commit, a wildcard
//     or inclusive becomes a fixed release in a published brief;
//   - an entry with an unaffected row, a status change or versions affected by
//     default derives a fix through the label;
//   - one branch's label hides that another branch has no fixed release;
//   - a record product that only loosely matches two brief products is given
//     to one of them;
//   - the scope gap stops excusing the range on a product entry, or starts
//     excusing a missing fixed release.
const (
	productLineBase    = `"defaultStatus":"affected","versions":[{"version":"9.3.2","status":"unaffected"},{"version":"9.0.12","status":"unaffected"}]}`
	labelledBound      = `{"vendor":"Example","product":"Gadget Central","defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"2031.4.1 HF5","status":"affected","versionType":"custom"}]}`
	proseBound         = `{"vendor":"Example","product":"Gadget Central","defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"6.2.0.0 or later","status":"affected","versionType":"semver"}]}`
	labelledGapWording = "names the fixed release: 2031.4.1 HF5."
	noFixGapWording    = "Do not infer a fixed release from these bounds"
)

func productLineFacts(id string, names ...string) primaryRecordFacts {
	var facts primaryRecordFacts
	for _, name := range names {
		facts.Included = append(facts.Included, affectedFact(id, name, `{"vendor":"Example","product":"`+name+`",`+productLineBase))
	}
	return facts
}

func recordedGaps(t *testing.T, briefYAML string) []string {
	t.Helper()
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(briefYAML), &doc); err != nil {
		t.Fatal(err)
	}
	assessment, _ := asStringMap(doc["source_assessment"])
	return yamlStringList(assessment["gaps"])
}

func primarySource(facts primaryRecordFacts) string {
	var b strings.Builder
	b.WriteString("Verified primary CVE evidence.\n")
	for _, fact := range facts.Included {
		raw, _ := json.Marshal(fact)
		b.Write(raw)
		b.WriteByte('\n')
	}
	return b.String() + "Original source:\n"
}

func TestProductLineMembersEachRecordTheirScopeGap(t *testing.T) {
	const id = "CVE-2099-5001"
	line := []string{"Widget", "Widget Advanced", "Widget Premium", "Widget Premium Advanced Edition"}
	facts := productLineFacts(id, line...)
	gaps := unresolvedPrimaryScopeGaps(facts, line)
	if len(gaps) != len(line) {
		t.Fatalf("each member of the product line needs its gap, got %d: %q", len(gaps), gaps)
	}
	for i, name := range line {
		if !strings.HasPrefix(gaps[i], id+" / "+name+": ") {
			t.Errorf("gap %d is not for %q: %q", i, name, gaps[i])
		}
	}

	// The checker's range omission for the base product is then covered.
	brief := injectAffectedRanges("affected_products: ["+strings.Join(line, ", ")+"]\n", scraper.RawItem{Source: "cisa-kev"}, facts)
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(brief), &doc); err != nil {
		t.Fatal(err)
	}
	quote, _ := json.Marshal(facts.Included[0])
	issue := groundingIssue{Kind: groundingKindMaterialOmission, Field: "affected_products", Subject: "Widget", SourceQuote: string(quote), Reason: "The brief lists Widget without the specific version information provided in the primary evidence."}
	if _, exempt := primaryScopeGapRecorded(issue, primarySource(facts), doc); !exempt {
		t.Fatalf("range omission for a product line member is not covered by its gap:\n%s", brief)
	}

	// No brief product has the record product's name: two loose matches stay
	// ambiguous, one is enough.
	if got := unresolvedPrimaryScopeGaps(productLineFacts(id, "Widget"), []string{"Widget Advanced", "Widget Premium"}); len(got) != 0 {
		t.Fatalf("a record product was given to one of two brief products it only resembles: %q", got)
	}
	if got := unresolvedPrimaryScopeGaps(productLineFacts(id, "Widget"), []string{"Example Widget", "Gadget"}); len(got) != 1 {
		t.Fatalf("one unambiguous vendor-qualified product lost its gap: %q", got)
	}
}

func TestReleaseLabelBoundsDeriveTheFixedRelease(t *testing.T) {
	entry := func(defaultStatus, versions string) string {
		return `{"product":"Gadget Central","defaultStatus":"` + defaultStatus + `","versions":[` + versions + `]}`
	}
	for name, tc := range map[string]struct {
		entry string
		want  []releaseBoundFix
	}{
		"hotfix label": {labelledBound, []releaseBoundFix{{Fixed: "2031.4.1 HF5", Range: "before 2031.4.1 HF5"}}},
		"patch label with a lower bound": {entry("unaffected", `{"version":"9.0.0","lessThan":"9.0.0 Patch 41","status":"affected"}`),
			[]releaseBoundFix{{Fixed: "9.0.0 Patch 41", Range: "from 9.0.0, before 9.0.0 Patch 41"}}},
		"one label per branch": {entry("unaffected", `{"version":"8.0","lessThan":"8.5 SP2","status":"affected"},{"version":"9.0","lessThan":"9.1.3","status":"affected"}`),
			[]releaseBoundFix{{Fixed: "8.5 SP2", Range: "from 8.0, before 8.5 SP2"}, {Fixed: "9.1.3", Range: "from 9.0, before 9.1.3"}}},
		"unspecified lower bound":        {entry("", `{"version":"unspecified","lessThan":"2.0.0","status":"affected","versionType":"custom"}`), []releaseBoundFix{{Fixed: "2.0.0", Range: "< 2.0.0"}}},
		"unspecified, inclusive":         {entry("", `{"version":"unspecified","lessThanOrEqual":"2.0.0","status":"affected"}`), nil},
		"unspecified, no upper bound":    {entry("", `{"version":"unspecified","status":"affected"}`), nil},
		"prose bound":                    {proseBound, nil},
		"URL bound":                      {entry("", `{"version":"16.0.1","lessThan":"https://example.com/releases","status":"affected"}`), nil},
		"wildcard pattern":               {entry("", `{"version":"0","lessThan":"2.* HF5","status":"affected"}`), nil},
		"commit bound":                   {entry("", `{"version":"0","lessThan":"0fab93d241cf HF5","status":"affected","versionType":"git"}`), nil},
		"inclusive label":                {entry("unaffected", `{"version":"0","lessThanOrEqual":"2031.4.1 HF5","status":"affected"}`), nil},
		"label beside an inclusive row":  {entry("unaffected", `{"version":"0","lessThan":"2031.4.1 HF5","status":"affected"},{"version":"2032.1","lessThanOrEqual":"2032.2","status":"affected"}`), nil},
		"label beside an unaffected row": {entry("unaffected", `{"version":"0","lessThan":"2031.4.1 HF5","status":"affected"},{"version":"2031.4.1 HF5","status":"unaffected"}`), nil},
		"label with a status change":     {entry("unaffected", `{"version":"0","lessThan":"2031.4.1 HF5","status":"affected","changes":[{"at":"2031.3","status":"unaffected"}]}`), nil},
		"label, affected by default":     {entry("affected", `{"version":"0","lessThan":"2031.4.1 HF5","status":"affected"}`), nil},
	} {
		var parsed cnaAffectedEntry
		if err := json.Unmarshal([]byte(tc.entry), &parsed); err != nil {
			t.Fatal(err)
		}
		if got := parsed.exclusiveReleaseBounds(); !slices.Equal(got, tc.want) {
			t.Errorf("%s: fixes=%+v want %+v", name, got, tc.want)
		}
	}

	// The label is a fixed release, not a range the product entry can carry.
	facts := primaryRecordFacts{Included: []cnaSourceFact{affectedFact("CVE-2099-5002", "Gadget Central", labelledBound)}}
	brief := injectAffectedRanges("affected_products: [Gadget Central]\n", scraper.RawItem{Source: "nvd"}, facts)
	if got := renderedProducts(t, brief); !slices.Equal(got, []string{"Gadget Central"}) {
		t.Fatalf("a release label was rendered into the product entry: %q", got)
	}
	open := primaryRecordFacts{Included: []cnaSourceFact{affectedFact("CVE-2099-5003", "Gadget Central", `{"product":"Gadget Central","versions":[{"version":"unspecified","lessThan":"2.0.0","status":"affected","versionType":"custom"}]}`)}}
	if got := renderedProducts(t, injectAffectedRanges("affected_products: [Gadget Central]\n", scraper.RawItem{Source: "nvd"}, open)); !slices.Equal(got, []string{"Gadget Central (< 2.0.0)"}) {
		t.Fatalf("an unspecified lower bound was not read as open: %q", got)
	}
}

func labelledRecordEvidence(t *testing.T, id, affected string) string {
	t.Helper()
	var record cnaSourceRecord
	if err := json.Unmarshal([]byte(`{"descriptions":[{"lang":"en","value":"Gadget Central before 2031.4.1 HF5 does not validate imported filter names."}],"affected":[`+affected+`]}`), &record); err != nil {
		t.Fatal(err)
	}
	facts, gap := record.sourceFacts(id)
	v := NewCVEVerifier(nil, nil)
	v.cache[id] = &CVEMeta{Exists: true, Verification: CVEVerification{Status: "verified", Source: "cve_program"}, CachedAt: time.Now(), CNAChecked: true, CNAFacts: facts, CNAGap: gap}
	return (&Pipeline{cveVerifier: v}).verifiedPrimaryEvidence([]string{id})
}

// The three statements the evidence makes about one record have to agree: the
// derived fix, the coverage note and the applicability limitation.
func TestEvidenceAboutAReleaseLabelAgreesWithItself(t *testing.T) {
	const id = "CVE-2099-5002"
	evidence := labelledRecordEvidence(t, id, labelledBound)
	for _, want := range []string{
		"- " + id + " / Gadget Central: fixed release 2031.4.1 HF5 (affected before 2031.4.1 HF5)",
		id + " / Gadget Central: release labels that are not plain version numbers.",
		labelledGapWording,
		"fixed releases are only those derived from exclusive affected bounds",
	} {
		if !strings.Contains(evidence, want) {
			t.Errorf("evidence lacks %q:\n%s", want, evidence)
		}
	}
	for _, contradiction := range []string{noFixGapWording, "usable remediation is not present"} {
		if strings.Contains(evidence, contradiction) {
			t.Errorf("evidence contradicts its derived fix with %q:\n%s", contradiction, evidence)
		}
	}

	prose := labelledRecordEvidence(t, id, proseBound)
	if strings.Contains(prose, "fixed release 6.2.0.0") || strings.Contains(prose, "names the fixed release") {
		t.Fatalf("a bound that is prose derived a fixed release:\n%s", prose)
	}
	if !strings.Contains(prose, noFixGapWording) || !strings.Contains(prose, "usable remediation is not present") {
		t.Fatalf("a bound that is prose lost its limitation:\n%s", prose)
	}
}

func TestScopeGapOfAReleaseLabelReplacesItsEarlierWording(t *testing.T) {
	const id = "CVE-2099-5002"
	facts := primaryRecordFacts{Included: []cnaSourceFact{affectedFact(id, "Gadget Central", labelledBound)}}
	earlier := id + " / Gadget Central: status or bounds that require interpretation. The supplied primary record cannot be mapped safely to release-version ranges; verify the installed branch against current vendor guidance. Do not infer a fixed release from these bounds; a fixed release may be reported when the supplied source explicitly states it for this product and CVE."
	oldest := strings.Replace(earlier, "Do not infer a fixed release from these bounds; a fixed release may be reported when the supplied source explicitly states it for this product and CVE.", "Do not infer a fixed release from this record.", 1)
	for name, retained := range map[string]string{"earlier": earlier, "oldest": oldest} {
		raw, err := yaml.Marshal(map[string]any{"affected_products": []string{"Gadget Central"}, "source_assessment": map[string]any{"gaps": []string{retained, "Separate vendor limitation"}}})
		if err != nil {
			t.Fatal(err)
		}
		updated := injectAffectedRanges(string(raw), scraper.RawItem{Source: "nvd"}, facts)
		gaps := recordedGaps(t, updated)
		if len(gaps) != 2 || !strings.Contains(gaps[0], labelledGapWording) || gaps[1] != "Separate vendor limitation" || strings.Contains(strings.Join(gaps, "\n"), "Do not infer") {
			t.Fatalf("%s wording was not replaced in place: %q", name, gaps)
		}
		if twice := injectAffectedRanges(updated, scraper.RawItem{Source: "nvd"}, facts); twice != updated {
			t.Fatalf("%s: replacing the gap is not idempotent", name)
		}
	}
}

func TestScopeGapExcusesTheRangeNotTheFixedRelease(t *testing.T) {
	const id = "CVE-2099-5002"
	facts := primaryRecordFacts{Included: []cnaSourceFact{affectedFact(id, "Gadget Central", labelledBound)}}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(injectAffectedRanges("affected_products: [Gadget Central]\n", scraper.RawItem{Source: "nvd"}, facts)), &doc); err != nil {
		t.Fatal(err)
	}
	quote, _ := json.Marshal(facts.Included[0])
	for field, wantExempt := range map[string]bool{"affected_products": true, "recommendation": false, "content": false} {
		issue := groundingIssue{Kind: groundingKindMaterialOmission, Field: field, Subject: "Gadget Central", SourceQuote: string(quote), Reason: "The brief omits the affected version range and fixed release the record states."}
		if _, exempt := primaryScopeGapRecorded(issue, primarySource(facts), doc); exempt != wantExempt {
			t.Errorf("%s: exempt=%v want %v", field, exempt, wantExempt)
		}
	}
}

// The URL the pipeline writes for a KEV-listed CVE is the one a KEV item
// names, so the identity check finds it in that item and still refuses it for
// a source that never mentions the catalog.
func TestKEVAttributionIsGroundedInAKEVItem(t *testing.T) {
	brief := EnrichBriefWithCVEs("title: Widget command injection (CVE-2099-5004)\npublished_at: 2099-01-02\n", []BundleCVE{{ID: "CVE-2099-5004", KEV: true}})
	if !strings.Contains(brief, "source_url: "+scraper.KEVCatalogURL) {
		t.Fatalf("enrichment does not cite the catalog page a KEV item names:\n%s", brief)
	}
	item := scraper.RawItem{Source: "cisa-kev", URL: "https://www.cve.org/CVERecord?id=CVE-2099-5004", Content: "CVE: CVE-2099-5004\nCatalog: CISA Known Exploited Vulnerabilities (KEV), " + scraper.KEVCatalogURL + ", added 2099-01-02."}
	if issues := identityGroundingIssues(groundingSource(item), brief); len(issues) != 0 {
		t.Fatalf("the catalog attribution is not grounded in a KEV item: %q", issues)
	}
	item.Content = "CVE: CVE-2099-5004\nA vendor advisory that names no catalog."
	if issues := identityGroundingIssues(groundingSource(item), brief); len(issues) != 1 || !strings.Contains(issues[0], "attribution absent from source") {
		t.Fatalf("an attribution the source lacks must still be reported: %q", issues)
	}
}
