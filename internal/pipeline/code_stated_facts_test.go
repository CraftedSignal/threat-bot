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
//     as open, with the same result, and so was a bound one CNA ends with "or
//     later";
//   - a retained brief kept the old gap wording beside the new one;
//   - a KEV item never named the catalog page, so the brief that attributed
//     exploitation to the catalog was rejected for an attribution its source
//     lacks, by a check on a URL the pipeline writes itself.
//
// And the ways a fix for those could go wrong:
//
//   - a bound that is a description ("6.2.0 onwards", "2.0 inclusive", "5.0
//     no fix"), a list, a URL, a commit, a wildcard or inclusive becomes a
//     fixed release in a published brief;
//   - an entry with an unaffected row, a status change or versions affected by
//     default derives a fix through the label;
//   - one branch's label hides that another branch has no fixed release;
//   - rows that lost their lower bounds are read as one range each;
//   - a record product that only loosely matches two brief products is given
//     to one of them;
//   - the scope gap stops excusing the range on a product entry, or starts
//     excusing a missing fixed release;
//   - a gap line stays after its record maps to ranges, two lines speak for
//     one scope, or a line somebody else wrote is removed;
//   - a record read in part loses its line, or the warning in it, because the
//     entries that need it were left out of the evidence.
//
// The bounds are the shapes CVE records use (a week of the public CVE list,
// December 2026) on invented products.
const (
	productLineBase = `"defaultStatus":"affected","versions":[{"version":"9.3.2","status":"unaffected"},{"version":"9.0.12","status":"unaffected"}]}`
	labelledBound   = `{"vendor":"Example","product":"Gadget Central","defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"2031.4.1 HF5","status":"affected","versionType":"custom"}]}`
	orLaterBound    = `{"vendor":"Example","product":"Gadget Central","defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"6.2.0.0 or later","status":"affected","versionType":"semver"}]}`
	proseBound      = `{"vendor":"Example","product":"Gadget Central","defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"6.2.0 onwards","status":"affected","versionType":"custom"}]}`
	openBound       = `{"product":"Gadget Central","versions":[{"version":"unspecified","lessThan":"2.0.0","status":"affected","versionType":"custom"}]}`
	unmappedGap     = "The supplied primary record cannot be mapped safely to release-version ranges; verify the installed branch against current vendor guidance."
	noFixGap        = "Do not infer a fixed release from these bounds; a fixed release may be reported when the supplied source explicitly states it for this product and CVE."
	labelGap        = "CVE-2099-5002 / Gadget Central: exclusive bounds that name a release but are not plain version numbers. " + unmappedGap
	earlierGap      = "CVE-2099-5002 / Gadget Central: status or bounds that require interpretation. " + unmappedGap + " " + noFixGap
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
	// below is an affected row with no lower bound that ends before bound.
	below := func(bound string) string {
		return entry("unaffected", `{"version":"0","lessThan":"`+bound+`","status":"affected","versionType":"custom"}`)
	}
	before := func(label string) []releaseBoundFix {
		return []releaseBoundFix{{Fixed: label, Range: "before " + label}}
	}
	for name, tc := range map[string]struct {
		entry string
		want  []releaseBoundFix
	}{
		"hotfix label":                       {labelledBound, before("2031.4.1 HF5")},
		"release with a dotted number":       {below("V11 R2.14"), before("V11 R2.14")},
		"label with its version in brackets": {below("10.3 HF1 (10.3.0.105)"), before("10.3 HF1 (10.3.0.105)")},
		"version with its build in brackets": {below("10.3 (10.3.0.18)"), before("10.3 (10.3.0.18)")},
		"build label":                        {below("1.5.0 Build 261118"), before("1.5.0 Build 261118")},
		"build and release label":            {below("1.3.1 Build 261021 Rel.160720"), before("1.3.1 Build 261021 Rel.160720")},
		"security update label":              {below("2022 SU6"), before("2022 SU6")},
		"update label with a letter": {entry("unaffected", `{"version":"8.0","lessThan":"8.0 U3n","status":"affected"}`),
			[]releaseBoundFix{{Fixed: "8.0 U3n", Range: "from 8.0, before 8.0 U3n"}}},
		"two qualifiers, one branch with a lower bound": {entry("unaffected", `{"version":"0","lessThan":"9.8 SP3 FP2 (9.8.3.203)","status":"affected"},{"version":"10","lessThan":"10.2 SP1 FP2 (10.2.1.205)","status":"affected"}`),
			[]releaseBoundFix{{Fixed: "9.8 SP3 FP2 (9.8.3.203)", Range: "before 9.8 SP3 FP2 (9.8.3.203)"}, {Fixed: "10.2 SP1 FP2 (10.2.1.205)", Range: "from 10, before 10.2 SP1 FP2 (10.2.1.205)"}}},
		"a label and a plain bound": {entry("unaffected", `{"version":"8.0","lessThan":"8.5 SP2","status":"affected"},{"version":"9.0","lessThan":"9.1.3","status":"affected"}`),
			[]releaseBoundFix{{Fixed: "8.5 SP2", Range: "from 8.0, before 8.5 SP2"}, {Fixed: "9.1.3", Range: "from 9.0, before 9.1.3"}}},
		"unspecified lower bound":  {entry("", `{"version":"unspecified","lessThan":"2.0.0","status":"affected","versionType":"custom"}`), []releaseBoundFix{{Fixed: "2.0.0", Range: "< 2.0.0"}}},
		"or later after a version": {orLaterBound, []releaseBoundFix{{Fixed: "6.2.0.0", Range: "before 6.2.0.0"}}},
		"or later after two spaces": {entry("unaffected", `{"version":"0","lessThan":"5.38.00.14  or later","status":"affected","versionType":"semver"}`),
			[]releaseBoundFix{{Fixed: "5.38.00.14", Range: "before 5.38.00.14"}}},

		// A word that stands by itself describes the bound; it names no release.
		"onwards":                     {proseBound, nil},
		"inclusive":                   {below("2.0 inclusive"), nil},
		"including":                   {below("2.0 including"), nil},
		"no fix":                      {below("5.0 no fix"), nil},
		"not fixed":                   {below("5.0 not fixed"), nil},
		"end of life":                 {below("5.0 EOL"), nil},
		"except":                      {below("5.0 except 4"), nil},
		"a date":                      {below("12 January 2024"), nil},
		"a number by itself":          {below("5.0 2024"), nil},
		"patch as a word":             {below("9.0.0 Patch 41"), nil},
		"an update's name":            {below("2022 SU6 November Security Update"), nil},
		"a list":                      {below("3.12.3, 3.15.0"), nil},
		"two versions":                {below("2.0.50727.8990 AND 4.7.4152.0"), nil},
		"a branch pattern":            {below("1.6.*"), nil},
		"a platform in brackets":      {below("2.0 (64-bit)"), nil},
		"a branch in brackets":        {below("5.0 (2.x)"), nil},
		"a short version in brackets": {below("3.5 (3.4)"), nil},
		"a label in brackets only":    {below("(10.3.0.105)"), nil},
		"or later after a label":      {below("10.3 HF1 or later"), nil},
		"or later and more":           {below("6.2.0.0 or later versions"), nil},
		"or later with a lower bound": {entry("unaffected", `{"version":"5.0","lessThan":"5.0 or later","status":"affected"}`), nil},
		"or later, inclusive":         {entry("unaffected", `{"version":"0","lessThanOrEqual":"6.2.0.0 or later","status":"affected"}`), nil},

		"unspecified, inclusive":              {entry("", `{"version":"unspecified","lessThanOrEqual":"2.0.0","status":"affected"}`), nil},
		"unspecified, no upper bound":         {entry("", `{"version":"unspecified","status":"affected"}`), nil},
		"rows that lost their lower bounds":   {entry("", `{"version":"unspecified","lessThan":"8.1.20","status":"affected"},{"version":"unspecified","lessThan":"9.0.14","status":"affected"}`), nil},
		"labels that lost their lower bounds": {entry("", `{"version":"unspecified","lessThan":"8.1 HF2","status":"affected"},{"version":"unspecified","lessThan":"9.0 HF1","status":"affected"}`), nil},
		"URL bound":                           {entry("", `{"version":"16.0.1","lessThan":"https://example.com/releases","status":"affected"}`), nil},
		"wildcard pattern":                    {entry("", `{"version":"0","lessThan":"2.* HF5","status":"affected"}`), nil},
		"commit bound":                        {entry("", `{"version":"0","lessThan":"0fab93d241cf HF5","status":"affected","versionType":"git"}`), nil},
		"inclusive label":                     {entry("unaffected", `{"version":"0","lessThanOrEqual":"2031.4.1 HF5","status":"affected"}`), nil},
		"label beside an inclusive row":       {entry("unaffected", `{"version":"0","lessThan":"2031.4.1 HF5","status":"affected"},{"version":"2032.1","lessThanOrEqual":"2032.2","status":"affected"}`), nil},
		"label beside an unaffected row":      {entry("unaffected", `{"version":"0","lessThan":"2031.4.1 HF5","status":"affected"},{"version":"2031.4.1 HF5","status":"unaffected"}`), nil},
		"label beside a commit row":           {entry("unaffected", `{"version":"0","lessThan":"2031.4.1 HF5","status":"affected"},{"version":"0fab93d241cf","lessThan":"1c2d3e4f5a6b","status":"affected","versionType":"git"}`), nil},
		"label beside a status change":        {entry("unaffected", `{"version":"0","lessThan":"2031.4.1 HF5","status":"affected"},{"version":"3.0","lessThan":"3.5","status":"affected","changes":[{"at":"3.2","status":"unaffected"}]}`), nil},
		"label with a status change":          {entry("unaffected", `{"version":"0","lessThan":"2031.4.1 HF5","status":"affected","changes":[{"at":"2031.3","status":"unaffected"}]}`), nil},
		"label, affected by default":          {entry("affected", `{"version":"0","lessThan":"2031.4.1 HF5","status":"affected"}`), nil},
	} {
		var parsed cnaAffectedEntry
		if err := json.Unmarshal([]byte(tc.entry), &parsed); err != nil {
			t.Fatal(err)
		}
		if got := parsed.exclusiveReleaseBounds(); !slices.Equal(got, tc.want) {
			t.Errorf("%s: fixes=%+v want %+v", name, got, tc.want)
		}
	}

	// What a product entry carries: a range in the feed's grammar, or nothing.
	for name, tc := range map[string]struct{ entry, want string }{
		"a release label is not a range":                   {labelledBound, "Gadget Central"},
		"an unspecified lower bound is open":               {openBound, "Gadget Central (< 2.0.0)"},
		"or later is not a range either":                   {orLaterBound, "Gadget Central"},
		"a description is not a range":                     {proseBound, "Gadget Central"},
		"rows that lost their lower bounds are not ranges": {entry("", `{"version":"unspecified","lessThan":"8.1.20","status":"affected"},{"version":"unspecified","lessThan":"9.0.14","status":"affected"}`), "Gadget Central"},
	} {
		facts := primaryRecordFacts{Included: []cnaSourceFact{affectedFact("CVE-2099-5002", "Gadget Central", tc.entry)}}
		if got := renderedProducts(t, injectAffectedRanges("affected_products: [Gadget Central]\n", scraper.RawItem{Source: "nvd"}, facts)); !slices.Equal(got, []string{tc.want}) {
			t.Errorf("%s: product entries %q want %q", name, got, tc.want)
		}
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
		// The limitation is about the range, and ends there.
		"- " + labelGap + "\n",
		"fixed releases are only those derived from exclusive affected bounds",
	} {
		if !strings.Contains(evidence, want) {
			t.Errorf("evidence lacks %q:\n%s", want, evidence)
		}
	}
	for _, contradiction := range []string{"Do not infer a fixed release", "usable remediation is not present"} {
		if strings.Contains(evidence, contradiction) {
			t.Errorf("evidence contradicts its derived fix with %q:\n%s", contradiction, evidence)
		}
	}

	// "or later" after a version names that version as the fixed release, and
	// the range stays out of the product entry.
	orLater := labelledRecordEvidence(t, id, orLaterBound)
	for _, want := range []string{"- " + id + " / Gadget Central: fixed release 6.2.0.0 (affected before 6.2.0.0)", "- " + labelGap + "\n"} {
		if !strings.Contains(orLater, want) {
			t.Errorf("evidence of an or-later bound lacks %q:\n%s", want, orLater)
		}
	}
	for _, contradiction := range []string{"Do not infer a fixed release", "usable remediation is not present"} {
		if strings.Contains(orLater, contradiction) {
			t.Errorf("evidence contradicts the fix of an or-later bound with %q:\n%s", contradiction, orLater)
		}
	}

	prose := labelledRecordEvidence(t, id, proseBound)
	if strings.Contains(prose, "fixed release 6.2.0") {
		t.Fatalf("a bound that is a description derived a fixed release:\n%s", prose)
	}
	if !strings.Contains(prose, noFixGap) || !strings.Contains(prose, "usable remediation is not present") {
		t.Fatalf("a bound that is a description lost its limitation:\n%s", prose)
	}
}

// One product of a record can have an entry whose label is its fixed release
// and another whose bound states none. The limitation then keeps its warning:
// the listed fix belongs to its own range only.
func TestScopeGapKeepsItsWarningWhenOneEntryStatesNoFix(t *testing.T) {
	const id = "CVE-2099-5002"
	facts := primaryRecordFacts{Included: []cnaSourceFact{
		affectedFact(id, "Gadget Central", labelledBound),
		affectedFact(id, "Gadget Central", `{"vendor":"Example","product":"Gadget Central","defaultStatus":"unaffected","versions":[{"version":"3.0","lessThanOrEqual":"3.5 HF1","status":"affected","versionType":"custom"}]}`),
	}}
	gaps := unresolvedPrimaryScopeGaps(facts, []string{"Gadget Central"})
	if len(gaps) != 1 || gaps[0] != earlierGap {
		t.Fatalf("a product with an entry that states no fix must keep the warning: %q", gaps)
	}
	if guidance := releaseBoundRemediationGuidance(facts); !strings.Contains(guidance, "fixed release 2031.4.1 HF5 (affected before 2031.4.1 HF5)") || strings.Contains(guidance, "3.5 HF1") {
		t.Fatalf("the fix must be listed for its own range only:\n%s", guidance)
	}
}

// The evidence can leave entries of a record out. What the pipeline did not
// read may be the entry that does not map or that states no fix, so a line
// recorded for the product stays, and keeps its warning. The checker's demand
// for the range is still excused by that line, and an entry left out for
// another product changes nothing for this one.
func TestScopeGapOfARecordReadInPartKeepsItsWarning(t *testing.T) {
	const (
		id      = "CVE-2099-5002"
		mapping = `{"product":"Gadget Central","versions":[{"version":"0","lessThan":"2.0","status":"affected"}]}`
		noFix   = `"defaultStatus":"unaffected","versions":[{"version":"3.0","lessThanOrEqual":"3.5 HF1","status":"affected","versionType":"custom"}]}`
	)
	sameProduct := affectedFact(id, "Gadget Central", `{"vendor":"Example","product":"Gadget Central",`+noFix)
	otherProduct := affectedFact(id, "Other Thing", `{"vendor":"Example","product":"Other Thing",`+noFix)
	unnamed := cnaSourceFact{CVEID: id, Kind: "affected", Text: `{"vendor":"Example",` + noFix}
	for name, tc := range map[string]struct {
		entry    string
		withheld cnaSourceFact
		gaps     []string
		want     []string
		product  string
	}{
		"the read entry maps":                      {mapping, sameProduct, []string{earlierGap}, []string{earlierGap}, "Gadget Central"},
		"the read entry names a release":           {labelledBound, sameProduct, []string{earlierGap}, []string{earlierGap}, "Gadget Central"},
		"a first line carries the warning":         {labelledBound, sameProduct, nil, []string{earlierGap}, "Gadget Central"},
		"an entry without a product name counts":   {labelledBound, unnamed, nil, []string{earlierGap}, "Gadget Central"},
		"another product's entry leaves the label": {labelledBound, otherProduct, []string{earlierGap}, []string{labelGap}, "Gadget Central"},
		"another product's entry leaves the range": {mapping, otherProduct, []string{earlierGap}, nil, "Gadget Central (< 2.0)"},
	} {
		facts := primaryRecordFacts{Included: []cnaSourceFact{affectedFact(id, "Gadget Central", tc.entry)}, Incomplete: []cnaSourceFact{tc.withheld}}
		raw, err := yaml.Marshal(map[string]any{"affected_products": []string{"Gadget Central"}, "source_assessment": map[string]any{"likelihood": "likely", "gaps": tc.gaps}})
		if err != nil {
			t.Fatal(err)
		}
		updated := injectAffectedRanges(string(raw), scraper.RawItem{Source: "nvd"}, facts)
		if got := recordedGaps(t, updated); !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, tc.want)
		}
		if got := renderedProducts(t, updated); !slices.Equal(got, []string{tc.product}) {
			t.Errorf("%s: product entries %q want %q", name, got, tc.product)
		}
		if tc.entry != labelledBound {
			continue
		}
		// The quoted facts are the ones the evidence carried, so the checker
		// cannot see that an entry was left out.
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(updated), &doc); err != nil {
			t.Fatal(err)
		}
		quote, _ := json.Marshal(facts.Included[0])
		issue := groundingIssue{Kind: groundingKindMaterialOmission, Field: "affected_products", Subject: "Gadget Central", SourceQuote: string(quote), Reason: "The brief lists Gadget Central without the version information of the primary evidence."}
		if _, exempt := primaryScopeGapRecorded(issue, primarySource(primaryRecordFacts{Included: facts.Included}), doc); !exempt {
			t.Errorf("%s: the recorded line no longer excuses the range a product entry cannot carry:\n%s", name, updated)
		}
	}
}

// The pipeline writes one line per CVE and product, and that line says what
// the record says now.
func TestMachineScopeGapSaysWhatTheRecordSaysNow(t *testing.T) {
	const (
		id       = "CVE-2099-5002"
		separate = "Separate vendor limitation"
		// Somebody else's words about the same scope, and the pipeline's own
		// about a record this run did not read.
		foreign = id + " / Gadget Central: the vendor has not confirmed the affected builds."
		// The same author ends with the sentence the pipeline prescribes, and
		// a product whose name starts with this product's name has its own gap.
		foreignPrescribed = id + " / Gadget Central: the vendor has not confirmed whether the 8.x branch is affected. " + unmappedGap
		otherProduct      = id + " / Gadget Central: Agent: status or bounds that require interpretation. " + unmappedGap + " " + noFixGap
		otherSpelling     = "cve-2099-5002 / gadget central: status or bounds that require interpretation. " + unmappedGap + " " + noFixGap
		otherCVE          = "CVE-2099-5999 / Gadget Central: status or bounds that require interpretation. " + unmappedGap + " " + noFixGap
	)
	oldest := strings.Replace(earlierGap, noFixGap, "Do not infer a fixed release from this record.", 1)
	inject := func(t *testing.T, entry string, gaps ...string) []string {
		t.Helper()
		facts := primaryRecordFacts{Included: []cnaSourceFact{affectedFact(id, "Gadget Central", entry)}}
		raw, err := yaml.Marshal(map[string]any{"affected_products": []string{"Gadget Central"}, "source_assessment": map[string]any{"gaps": gaps}})
		if err != nil {
			t.Fatal(err)
		}
		updated := injectAffectedRanges(string(raw), scraper.RawItem{Source: "nvd"}, facts)
		if twice := injectAffectedRanges(updated, scraper.RawItem{Source: "nvd"}, facts); twice != updated {
			t.Fatalf("writing the gap is not idempotent:\n%s\n---\n%s", updated, twice)
		}
		return recordedGaps(t, updated)
	}
	// The list goes with its last line, and with it an assessment that held
	// nothing else; other keys of the assessment stay.
	facts := primaryRecordFacts{Included: []cnaSourceFact{affectedFact(id, "Gadget Central", openBound)}}
	for assessment, want := range map[string]string{
		"source_assessment:\n  gaps:\n    - \"" + earlierGap + "\"\n":                       "affected_products:\n    - Gadget Central (< 2.0.0)\n",
		"source_assessment:\n  likelihood: likely\n  gaps:\n    - \"" + earlierGap + "\"\n": "affected_products:\n    - Gadget Central (< 2.0.0)\nsource_assessment:\n    likelihood: likely\n",
	} {
		if got := injectAffectedRanges("affected_products: [Gadget Central]\n"+assessment, scraper.RawItem{Source: "nvd"}, facts); got != want {
			t.Errorf("a list emptied of its last gap:\n got %q\nwant %q", got, want)
		}
	}
	for name, tc := range map[string]struct {
		entry string
		gaps  []string
		want  []string
	}{
		"earlier wording is replaced in place":                     {labelledBound, []string{earlierGap, separate}, []string{labelGap, separate}},
		"oldest wording is replaced in place":                      {labelledBound, []string{separate, oldest}, []string{separate, labelGap}},
		"several wordings become one line":                         {labelledBound, []string{earlierGap, separate, oldest, labelGap}, []string{labelGap, separate}},
		"a new gap goes last":                                      {labelledBound, []string{separate}, []string{separate, labelGap}},
		"a record that maps now loses its line":                    {openBound, []string{earlierGap, separate}, []string{separate}},
		"and every wording of it":                                  {openBound, []string{oldest, separate, earlierGap}, []string{separate}},
		"another author's line stays":                              {openBound, []string{foreign, separate}, []string{foreign, separate}},
		"another record's line stays":                              {openBound, []string{otherCVE, earlierGap}, []string{otherCVE}},
		"another author's line with the prescribed sentence stays": {openBound, []string{foreignPrescribed, earlierGap}, []string{foreignPrescribed}},
		"another product's line stays":                             {openBound, []string{otherProduct, earlierGap}, []string{otherProduct}},
		"a line in another spelling of the scope is the same line": {labelledBound, []string{otherSpelling, separate}, []string{labelGap, separate}},
		"and goes with it when the record maps":                    {openBound, []string{otherSpelling, separate}, []string{separate}},
		"the last gap takes the list with it":                      {openBound, []string{earlierGap}, nil},
		"another author's line stays beside the pipeline's":        {labelledBound, []string{foreign}, []string{foreign, labelGap}},
	} {
		if got := inject(t, tc.entry, tc.gaps...); !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, tc.want)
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

	// A line still recorded for a record that maps now excuses nothing: the
	// range it would excuse is one the record states.
	mapped := primaryRecordFacts{Included: []cnaSourceFact{affectedFact(id, "Gadget Central", `{"product":"Gadget Central","versions":[{"version":"0","lessThanOrEqual":"2.0","status":"affected"}]}`)}}
	stale := map[string]any{"affected_products": []any{"Gadget Central"}, "source_assessment": map[string]any{"gaps": []any{earlierGap}}}
	quote, _ = json.Marshal(mapped.Included[0])
	issue := groundingIssue{Kind: groundingKindMaterialOmission, Field: "affected_products", Subject: "Gadget Central", SourceQuote: string(quote), Reason: "The brief lists Gadget Central without the affected versions the record states."}
	if _, exempt := primaryScopeGapRecorded(issue, primarySource(mapped), stale); exempt {
		t.Fatal("a line left from before the record mapped excused a range the record states")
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
