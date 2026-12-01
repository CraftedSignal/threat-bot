package pipeline

import (
	"context"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"gopkg.in/yaml.v3"
	"strings"
	"testing"
)

func TestUnaffectedBranchReleaseFactsAreIncludedWithoutCrossBranchClaims(t *testing.T) {
	const brief = "title: Linux CVE-2026-99852\ncontent: |\n  ## Recommendation\n  Review the Linux advisory.\naffected_products: [Linux]\n"
	primary := primaryRecordFacts{Included: []cnaSourceFact{{CVEID: "CVE-2026-99852", Product: "Linux", Kind: "affected", Text: `{"product":"Linux","defaultStatus":"affected","versions":[{"version":"5.8","status":"affected"},{"version":"0","lessThan":"5.8","status":"unaffected","versionType":"semver"},{"version":"5.10.275","lessThanOrEqual":"5.10.*","status":"unaffected","versionType":"semver"},{"version":"6.6.163","lessThanOrEqual":"6.6.*","status":"unaffected","versionType":"semver"},{"version":"7.4-rc1","lessThanOrEqual":"*","status":"unaffected","versionType":"original_commit_for_fix"}]}`}}}
	got := injectUnaffectedBranchReleases(brief, primary)
	for _, s := range []string{"CVE-2026-99852", "5.10.275", "5.10.*", "6.6.163", "6.6.*"} {
		if !strings.Contains(got, s) {
			t.Errorf("missing %q", s)
		}
	}
	if strings.Contains(got, "7.4-rc1") || strings.Contains(got, "5.8 through") {
		t.Fatal("unsupported branch inference")
	}
	if twice := injectUnaffectedBranchReleases(got, primary); twice != got {
		t.Fatal("injection is not idempotent")
	}
}

func TestUnaffectedBranchReleaseFactsRequireCompleteMatchingRecord(t *testing.T) {
	const brief = "title: Example CVE-2026-99852\ncontent: Original text.\naffected_products: [Linux]\n"
	fact := cnaSourceFact{CVEID: "CVE-2026-99852", Product: "Linux", Kind: "affected", Text: `{"product":"Linux","defaultStatus":"affected","versions":[{"version":"5.10.275","lessThanOrEqual":"5.10.*","status":"unaffected","versionType":"semver"}]}`}
	for _, tc := range []primaryRecordFacts{
		{Included: []cnaSourceFact{fact}, Truncated: true},
		{Included: []cnaSourceFact{fact}, Incomplete: []cnaSourceFact{fact}},
		{Included: []cnaSourceFact{{CVEID: "CVE-2026-99852", Product: "Other", Kind: "affected", Text: fact.Text}}},
		{Included: []cnaSourceFact{{CVEID: "CVE-2026-99852", Product: "Linux", Kind: "affected", Text: strings.ReplaceAll(fact.Text, "5.10.*", "5.11.*")}}},
	} {
		if got := injectUnaffectedBranchReleases(brief, tc); got != brief {
			t.Fatalf("unsafe fact changed brief: %s", got)
		}
	}
}

func TestFirstGroundingCheckReceivesUnaffectedLinuxBranches(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	client := &rangeCheckLLM{}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 1})
	v := NewCVEVerifier(nil, nil)
	id := "CVE-2026-99852"
	v.cache[id] = &CVEMeta{Exists: true, Verification: CVEVerification{Status: "verified", Source: "cve_program"}, CachedAt: time.Now(), CNAChecked: true, CNAFacts: []cnaSourceFact{{CVEID: id, Product: "Linux", Kind: "affected", Text: `{"product":"Linux","defaultStatus":"affected","versions":[{"version":"5.10.275","lessThanOrEqual":"5.10.*","status":"unaffected","versionType":"semver"}]}`}}}
	p.cveVerifier = v
	p.cveEnricher = NewCVEEnricher(v)
	item := scraper.RawItem{SourceID: "nvd:" + id, Source: "nvd", Title: "Linux " + id, URL: "https://nvd.nist.gov/vuln/detail/" + id, Content: "Linux kernel vulnerability " + id, Enriched: true}
	raw, err := yaml.Marshal(map[string]any{"id": "brief-linux-test", "slug": "linux-test", "title": "Linux " + id, "summary": "Linux kernel issue.", "severity": "medium", "published_at": "2026-11-16T00:00:00Z", "content": "## Overview\nLinux kernel issue.\n\n## Recommendation\nConsult the vendor.", "affected_vendors": []string{"Linux"}, "affected_products": []string{"Linux"}, "references": []string{item.URL}, "exploitation_evidence": map[string]string{"status": "unknown"}})
	if err != nil {
		t.Fatal(err)
	}
	state := processingCandidate{Item: item, BriefYAML: string(raw), Score: 5, Confidence: 1, Extraction: &ExtractionResult{CVEs: []string{id}, AffectedProducts: []string{"Linux"}}}
	if err := p.processCandidate(context.Background(), p.processingInputKey(item), state); err != nil {
		t.Fatal(err)
	}
	_, generated, ok := strings.Cut(client.firstCheck, "## Generated Brief (YAML)")
	if !ok {
		t.Fatal("grounding check did not run")
	}
	for _, fact := range []string{"5.10.275", "5.10.*", "listed as unaffected"} {
		if !strings.Contains(generated, fact) {
			t.Errorf("first grounding candidate missing %s", fact)
		}
	}
}
