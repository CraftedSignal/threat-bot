package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

func TestCNAOpenSemverRetainedFindingsRequireExactEvidence(t *testing.T) {
	const cve = "CVE-2026-142154"
	issue := "Recommendation: The source material explicitly states that usable remediation is not present in the CNA evidence, and the brief's source_assessment.gaps acknowledges that the supplied primary record cannot be mapped to a fixed release. Recommending a specific version upgrade contradicts the source's assessment of uncertainty. (Upgrade to CodeIgniter4 4.7.5 or later.)"
	var record cnaSourceRecord
	if err := json.Unmarshal([]byte(`{"affected":[`+codeIgniterAffected+`]}`), &record); err != nil {
		t.Fatal(err)
	}
	facts, _ := record.sourceFacts(cve)
	primary := primaryRecordFacts{Included: facts}
	gap := cve + " / CodeIgniter4: status or bounds that require interpretation. The supplied primary record cannot be mapped safely to release-version ranges; verify the installed branch against current vendor guidance. Do not infer a fixed release from these bounds; a fixed release may be reported when the supplied source explicitly states it for this product and CVE."
	state := processingCandidate{Item: scraper.RawItem{Source: "nvd", SourceID: "nvd:" + cve}, BriefYAML: "source_assessment:\n  gaps:\n    - '" + gap + "'\n    - '  unrelated limitation  '\n    - null\n    - {note: keep}\n", GroundingRecheckFailed: true, Issues: []string{issue, "another finding"}, GroundingAttemptCount: 1}
	for name, mutate := range map[string]func(*processingCandidate, *primaryRecordFacts){
		"wrong source":      func(s *processingCandidate, _ *primaryRecordFacts) { s.Item.SourceID = "nvd:CVE-2026-142155" },
		"different issue":   func(s *processingCandidate, _ *primaryRecordFacts) { s.Issues[0] += " extra" },
		"changed record":    func(_ *processingCandidate, p *primaryRecordFacts) { p.Included[0].Text += " " },
		"incomplete record": func(_ *processingCandidate, p *primaryRecordFacts) { p.Truncated = true },
	} {
		t.Run(name, func(t *testing.T) {
			s := state
			s.Issues = append([]string(nil), state.Issues...)
			p := primary
			p.Included = append([]cnaSourceFact(nil), primary.Included...)
			mutate(&s, &p)
			if removeStaleCNAFinding(&s, p) {
				t.Fatal("migrated without the exact retained finding and evidence")
			}
		})
	}
	if !removeStaleCNAFinding(&state, primary) || len(state.Issues) != 1 || state.Issues[0] != "another finding" || state.GroundingAttemptCount != 1 {
		t.Fatalf("migration lost unrelated state: %+v", state)
	}
	if strings.Contains(state.BriefYAML, gap) || !strings.Contains(state.BriefYAML, "unrelated limitation") {
		t.Fatalf("migration did not remove only its contradicted machine gap: %s", state.BriefYAML)
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(state.BriefYAML), &doc); err != nil {
		t.Fatal(err)
	}
	gaps := doc["source_assessment"].(map[string]any)["gaps"].([]any)
	if len(gaps) != 3 || gaps[0] != "  unrelated limitation  " || gaps[1] != nil || gaps[2].(map[string]any)["note"] != "keep" {
		t.Fatalf("unrelated gap values changed: %#v", gaps)
	}
}

func TestCNASemverRetainedCheckpointRechecksOnceAndHoldsAcrossRestart(t *testing.T) {
	const cve = "CVE-2026-142154"
	item := scraper.RawItem{Source: "nvd", SourceID: "nvd:" + cve, Title: "CodeIgniter4 " + cve, URL: "https://nvd.nist.gov/vuln/detail/" + cve, Content: "CodeIgniter4 before 4.7.5 is affected.", Enriched: true}
	item.Revision = item.ContentRevision()
	gap := cve + " / CodeIgniter4: status or bounds that require interpretation. The supplied primary record cannot be mapped safely to release-version ranges; verify the installed branch against current vendor guidance. Do not infer a fixed release from these bounds; a fixed release may be reported when the supplied source explicitly states it for this product and CVE."
	brief := strings.Replace(validWindowsPathBriefYAML, "title: Windows Path Detection", "title: CodeIgniter4 "+cve, 1) + "\naffected_products: [CodeIgniter4]\nsource_assessment:\n  gaps:\n    - '" + gap + "'\n    - unrelated limitation\n"
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordGroundingAttempt(item.SourceID); err != nil {
		t.Fatal(err)
	}
	var record cnaSourceRecord
	if err := json.Unmarshal([]byte(`{"affected":[`+codeIgniterAffected+`]}`), &record); err != nil {
		t.Fatal(err)
	}
	facts, coverage := record.sourceFacts(cve)
	calls := 0
	client := referenceTestLLM{respond: func(ctx context.Context, prompt, _ string, _ *llm.Schema, _ any) error {
		calls++
		if stage := llm.CallMetadataFromContext(ctx).Stage; stage != "grounding" {
			t.Fatalf("unexpected model stage: %s", stage)
		}
		if !strings.Contains(prompt, "fixed release 4.7.5") || strings.Contains(prompt, gap) || !strings.Contains(prompt, "unrelated limitation") {
			t.Fatalf("recheck did not receive corrected, preserved evidence")
		}
		return errors.New("test provider outage")
	}}
	cfg := Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 2, RetryBackoff: -time.Second}
	makePipe := func() *Pipeline {
		p := New(cfg)
		p.cveVerifier.cache[cve] = &CVEMeta{Exists: true, Verification: CVEVerification{Status: "verified", Source: "cve_program"}, CachedAt: time.Now(), CNAChecked: true, CNAFacts: facts, CNAGap: coverage}
		return p
	}
	p := makePipe()
	state := processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1, Issues: []string{staleCNAFindings[item.SourceID].issue}, GroundingFindingPolicy: groundingFindingPolicyVersion, GroundingRecheckFailed: true, GroundingAttemptCount: 1}
	if err := p.saveCandidate(p.processingInputKey(item), state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := p.processItem(context.Background(), item); err == nil || calls != 1 {
		t.Fatalf("expected one failed grounding check: calls=%d err=%v", calls, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg.DB = db
	var hold durableGroundingHoldError
	if err := makePipe().processItem(context.Background(), item); !errors.As(err, &hold) || calls != 1 {
		t.Fatalf("restart failed to hold exhausted retry: calls=%d err=%v", calls, err)
	}
	if seen, err := db.HasSeen(item.SourceID); err != nil || seen {
		t.Fatalf("unresolved candidate consumed: seen=%v err=%v", seen, err)
	}
	if attempts, reserved, err := db.ReserveGroundingAttemptWithinLimit(item.SourceID, 2); err != nil || reserved || attempts != 2 {
		t.Fatalf("attempt budget changed: attempts=%d reserved=%v err=%v", attempts, reserved, err)
	}
}

// Matches the retained CNA affected record for CVE-2026-142154. The NVD
// description and this record both identify 4.7.5 as the exclusive endpoint.
const codeIgniterAffected = `{"vendor":"codeigniter4","product":"CodeIgniter4","defaultStatus":"unaffected","versions":[{"version":"0","status":"affected","versionType":"semver","lessThan":"4.7.5"},{"version":"4.7.5","status":"unaffected","versionType":"semver"}]}`

func TestCNASemverUnaffectedEndpointPreservesOpenRange(t *testing.T) {
	var entry cnaAffectedEntry
	if err := json.Unmarshal([]byte(codeIgniterAffected), &entry); err != nil {
		t.Fatal(err)
	}
	if got, ok := entry.ranges(); !ok || !slices.Equal(got, []string{"< 4.7.5"}) {
		t.Fatalf("source range = %v, %v", got, ok)
	}
	var record cnaSourceRecord
	if err := json.Unmarshal([]byte(`{"affected":[`+codeIgniterAffected+`]}`), &record); err != nil {
		t.Fatal(err)
	}
	facts, gap := record.sourceFacts("CVE-2026-142154")
	if strings.Contains(gap, "usable remediation is not present") {
		t.Fatalf("coverage contradicts the exclusive bound: %s", gap)
	}
	primary := primaryRecordFacts{Included: facts}
	guidance := releaseBoundRemediationGuidance(primary)
	if !strings.Contains(guidance, "fixed release 4.7.5 (affected < 4.7.5)") || strings.Contains(guidance, "only within the same release branch") {
		t.Fatalf("wrong remediation guidance: %s", guidance)
	}
	if gaps := unresolvedPrimaryScopeGaps(primary, nil); len(gaps) != 0 {
		t.Fatalf("resolved record incorrectly flagged unresolved: %v", gaps)
	}
	brief := "title: CodeIgniter4 CVE-2026-142154\naffected_products: [CodeIgniter4]\n"
	got := renderedProducts(t, injectAffectedRanges(brief, scraper.RawItem{Source: "nvd"}, primary))
	if !slices.Equal(got, []string{"CodeIgniter4 (< 4.7.5)"}) {
		t.Fatalf("injected products = %v", got)
	}
}

func TestCNASemverEndpointsRejectAmbiguity(t *testing.T) {
	for name, versions := range map[string]string{
		"endpoint within range": `[{"version":"0","status":"affected","versionType":"semver","lessThan":"4.7.5"},{"version":"4.7.4","status":"unaffected","versionType":"semver"}]`,
		"different type":        `[{"version":"0","status":"affected","versionType":"semver","lessThan":"4.7.5"},{"version":"4.7.5","status":"unaffected","versionType":"git"}]`,
		"equal lower bound":     `[{"version":"4.7.5","status":"affected","versionType":"semver","lessThan":"4.7.5"},{"version":"4.7.5","status":"unaffected","versionType":"semver"}]`,
		"reversed lower bound":  `[{"version":"5.0.0","status":"affected","versionType":"semver","lessThan":"4.7.5"},{"version":"4.7.5","status":"unaffected","versionType":"semver"}]`,
		"ambiguous lower bound": `[{"version":"3.00.0","status":"affected","versionType":"semver","lessThan":"4.7.5"},{"version":"4.7.5","status":"unaffected","versionType":"semver"}]`,
		"overflowing lower":     `[{"version":"18446744073709551616.0.0","status":"affected","versionType":"semver","lessThan":"4.7.5"},{"version":"4.7.5","status":"unaffected","versionType":"semver"}]`,
		"multiple affected":     `[{"version":"0","status":"affected","versionType":"semver","lessThan":"4.7.5"},{"version":"5.0.0","status":"affected","versionType":"semver","lessThan":"6.0.0"},{"version":"4.7.5","status":"unaffected","versionType":"semver"}]`,
		"prerelease":            `[{"version":"0","status":"affected","versionType":"semver","lessThan":"4.7.5-rc1"},{"version":"4.7.5-rc1","status":"unaffected","versionType":"semver"}]`,
		"changes":               `[{"version":"0","status":"affected","versionType":"semver","lessThan":"4.7.5","changes":[{"at":"2.0.0","status":"unaffected"}]},{"version":"4.7.5","status":"unaffected","versionType":"semver"}]`,
		"inclusive endpoint":    `[{"version":"0","status":"affected","versionType":"semver","lessThanOrEqual":"4.7.5"},{"version":"4.7.5","status":"unaffected","versionType":"semver"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			var entry cnaAffectedEntry
			if err := json.Unmarshal([]byte(`{"product":"Widget","defaultStatus":"unaffected","versions":`+versions+`}`), &entry); err != nil {
				t.Fatal(err)
			}
			if got, ok := entry.ranges(); ok || len(entry.exclusiveReleaseBounds()) != 0 {
				t.Fatalf("ambiguous range accepted: %v", got)
			}
		})
	}
}

// These numeric semver intervals and explicit unaffected endpoints are from
// the primary CNA records observed in production on 2026-12-12. Rejecting a
// nonzero lower bound produced a contradictory machine gap, then paid repair
// rejected the fixed release the shared release-bound policy supports.
func TestCNANumericSemverIntervalEndpointKeepsSourceScopeConsistent(t *testing.T) {
	for _, tc := range []struct{ cve, product, lower, fixed string }{
		{"CVE-2026-150323", "incus", "7.0.0", "7.7.0"},
		{"CVE-2026-150316", "incus", "6.0.0", "6.0.8"},
		{"CVE-2026-147791", "OpenL Studio", "5.25.0", "7.0.0"},
		{"CVE-2099-4001", "Numeric ordering", "7.9.0", "7.10.0"},
	} {
		t.Run(tc.cve, func(t *testing.T) {
			entry := cnaAffectedEntry{Product: tc.product, DefaultStatus: "unaffected", Versions: []cnaAffectedVersion{
				{Version: tc.lower, LessThan: tc.fixed, Status: "affected", VersionType: "semver"},
				{Version: tc.fixed, Status: "unaffected", VersionType: "semver"},
			}}
			raw, err := json.Marshal(entry)
			if err != nil {
				t.Fatal(err)
			}
			var record cnaSourceRecord
			if err := json.Unmarshal([]byte(`{"affected":[`+string(raw)+`]}`), &record); err != nil {
				t.Fatal(err)
			}
			facts, gap := record.sourceFacts(tc.cve)
			if strings.Contains(gap, "usable remediation is not present") {
				t.Fatalf("coverage contradicts the stated exclusive endpoint: %s", gap)
			}
			primary := primaryRecordFacts{Included: facts}
			wantRange := ">= " + tc.lower + ", < " + tc.fixed
			if got, ok := entry.ranges(); !ok || !slices.Equal(got, []string{wantRange}) {
				t.Fatalf("numeric semver source range lost: %v, %v", got, ok)
			}
			if gaps := unresolvedPrimaryScopeGaps(primary, nil); len(gaps) != 0 {
				t.Fatalf("a literal interval was labeled unmappable: %v", gaps)
			}
			if guidance := releaseBoundRemediationGuidance(primary); !strings.Contains(guidance, "fixed release "+tc.fixed+" (affected "+wantRange+")") {
				t.Fatalf("assembly/checker lack the same endpoint evidence: %s", guidance)
			}
			brief := "title: " + tc.cve + "\naffected_products: [" + tc.product + "]\n"
			if got := renderedProducts(t, injectAffectedRanges(brief, scraper.RawItem{Source: "nvd"}, primary)); !slices.Equal(got, []string{tc.product + " (" + wantRange + ")"}) {
				t.Fatalf("deterministic applicability lost its lower bound: %v", got)
			}
			for name, unsafe := range map[string]primaryRecordFacts{
				"truncated":        {Included: facts, Truncated: true},
				"multiple entries": {Included: append(append([]cnaSourceFact(nil), facts...), facts[0])},
				"incomplete entry": {Included: facts, Incomplete: facts},
			} {
				t.Run(name, func(t *testing.T) {
					if guidance := releaseBoundRemediationGuidance(unsafe); guidance != "" {
						t.Fatalf("partial or ambiguous record produced fixed-release guidance: %s", guidance)
					}
				})
			}
		})
	}
}
