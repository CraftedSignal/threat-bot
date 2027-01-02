package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// A vendor can ship the mitigation for a new vulnerability under an older
// CVE's identifier, so every report of the new one names both. The fixtures
// below model that: the report's subject has no CVE record yet, and the older
// CVE it cross-references has a complete one and is in CISA KEV.
const (
	crossRefSubjectCVE    = "CVE-2099-7001"
	crossRefReferencedCVE = "CVE-2099-6001"
	crossRefSubjectScope  = "Example Mail Server Subscription Edition"
)

// The record products of the cross-referenced CVE, as the injector renders them.
var crossRefReferencedProducts = []string{
	"Example Mail Server 2016 Cumulative Update 23 (>= 15.01.0.0, < 15.01.2507.069)",
	"Example Mail Server 2019 Cumulative Update 14 (>= 15.02.0.0, < 15.02.1544.041)",
}

const crossRefReferencedRecord = `{"containers":{"cna":{
  "descriptions":[{"lang":"en","value":"Improper neutralization of input in Example Mail Server allows spoofing over a network."}],
  "affected":[
    {"vendor":"ExampleCo","product":"Example Mail Server 2016 Cumulative Update 23","versions":[{"version":"15.01.0.0","lessThan":"15.01.2507.069","versionType":"custom","status":"affected"}]},
    {"vendor":"ExampleCo","product":"Example Mail Server 2019 Cumulative Update 14","versions":[{"version":"15.02.0.0","lessThan":"15.02.1544.041","versionType":"custom","status":"affected"}]}
  ]}}}`

const crossRefArticle = "ExampleCo confirmed exploitation of " + crossRefSubjectCVE + " (CVSS score: 9.3), a cross-site scripting flaw in " + crossRefSubjectScope + ". No patch is available. " +
	"Customers can apply the mitigation manually with the mitigation tool, specifying " + crossRefReferencedCVE + ". " +
	"This is the same mitigation previously released for " + crossRefReferencedCVE + "."

func crossRefItem(title string) scraper.RawItem {
	return scraper.RawItem{SourceID: "news:cross-reference", Source: "the-hacker-news", Title: title, URL: "https://news.example/mail-server-zero-day", Content: crossRefArticle, Enriched: true}
}

func crossRefDeclaredItem() scraper.RawItem {
	return crossRefItem("New Example Mail Server Zero-Day " + crossRefSubjectCVE + " Under Active Attack")
}

func crossRefBrief(t *testing.T) string {
	t.Helper()
	raw, err := yaml.Marshal(map[string]any{
		"id": "brief-mail-server-zero-day", "slug": "mail-server-zero-day",
		"title":    "Example Mail Server zero-day exploited (" + crossRefSubjectCVE + ")",
		"summary":  "ExampleCo confirmed exploitation of a cross-site scripting flaw in " + crossRefSubjectScope + "; no patch is available.",
		"severity": "critical", "published_at": "2026-12-07T00:00:00Z",
		"content":          "## Overview\nExampleCo confirmed exploitation of " + crossRefSubjectCVE + " in " + crossRefSubjectScope + ".\n\n## Recommendation\nApply the mitigation; with the mitigation tool, specify " + crossRefReferencedCVE + ", whose mitigation is reused.",
		"affected_vendors": []string{"ExampleCo"}, "affected_products": []string{crossRefSubjectScope},
		"references": []string{"https://news.example/mail-server-zero-day"}, "exploitation_evidence": map[string]string{"status": "unknown"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// crossRefVerifier holds the verifier state production reached: the subject is
// "not_found via cve_program" and the cross-referenced CVE is verified.
func crossRefVerifier(t *testing.T) *CVEVerifier {
	t.Helper()
	var record struct {
		Containers struct {
			CNA cnaSourceRecord `json:"cna"`
		} `json:"containers"`
	}
	if err := json.Unmarshal([]byte(crossRefReferencedRecord), &record); err != nil {
		t.Fatal(err)
	}
	facts, gap := record.Containers.CNA.sourceFacts(crossRefReferencedCVE)
	kev := scraper.NewKEVCatalog()
	if err := kev.Replace([]string{crossRefReferencedCVE}); err != nil {
		t.Fatal(err)
	}
	v := NewCVEVerifier(nil, kev)
	now := time.Now()
	v.cache[crossRefSubjectCVE] = &CVEMeta{Verification: CVEVerification{Status: "not_found", Source: "cve_program", CheckedAt: now}, CachedAt: now, CNAChecked: true}
	v.cache[crossRefReferencedCVE] = &CVEMeta{Exists: true, CVSS: 8.1, CPEs: []string{"cpe:2.3:a:exampleco:example_mail_server:*:*:*:*:*:*:*:*"}, Verification: CVEVerification{Status: "verified", Source: "nvd", CheckedAt: now}, CachedAt: now, CNAChecked: true, CNAFacts: facts, CNAGap: gap}
	return v
}

func briefProducts(t *testing.T, briefYAML string) []string {
	t.Helper()
	return yamlStringList(parseBriefFrontmatter(briefYAML)["affected_products"])
}

// The 2026-12-07 quarantine: the checker rejected exactly the record products
// of the cross-referenced CVE, which the pipeline itself had added. The item's
// title declares its subject, so the outcome must not depend on whether the
// extraction model also listed the cross-referenced CVE.
func TestCrossReferencedCVERecordDoesNotScopeADeclaredSubject(t *testing.T) {
	p := &Pipeline{cveVerifier: crossRefVerifier(t)}
	for name, extraction := range map[string]*ExtractionResult{
		"extraction names the subject":        {CVEs: []string{crossRefSubjectCVE}},
		"extraction also names the reference": {CVEs: []string{crossRefSubjectCVE, crossRefReferencedCVE}},
		"no extraction":                       nil,
	} {
		t.Run(name, func(t *testing.T) {
			got := briefProducts(t, p.injectSourceRanges(crossRefBrief(t), crossRefDeclaredItem(), extraction))
			if !reflect.DeepEqual(got, []string{crossRefSubjectScope}) {
				t.Fatalf("affected_products = %q, want only the source's own scope", got)
			}
		})
	}
}

// The checker must not receive the cross-referenced record as primary
// evidence either: it would report the record's products as omissions.
func TestCrossReferencedCVERecordIsNotCheckerEvidence(t *testing.T) {
	p := &Pipeline{cveVerifier: crossRefVerifier(t)}
	extraction := &ExtractionResult{CVEs: []string{crossRefSubjectCVE, crossRefReferencedCVE}}
	evidence := p.groundingEvidence(crossRefDeclaredItem(), extraction, crossRefBrief(t))
	if strings.Contains(evidence, "Verified primary CVE evidence") || strings.Contains(evidence, "15.01.2507.069") {
		t.Fatalf("cross-referenced record became primary evidence:\n%s", evidence)
	}
	if !strings.Contains(evidence, crossRefArticle) {
		t.Fatal("original source evidence lost")
	}
}

// Writer and checker must see the same records, or the writer states record
// facts the checker cannot verify.
func TestCrossReferencedCVERecordIsNotAssemblyEvidence(t *testing.T) {
	p, prompts := evidenceAssemblyPipeline(t, crossRefVerifier(t))
	extraction := &ExtractionResult{CVEs: []string{crossRefSubjectCVE, crossRefReferencedCVE}}
	if err := p.writeBrief(context.Background(), &processingCandidate{Item: crossRefDeclaredItem(), Extraction: extraction}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains((*prompts)[0], "15.01.2507.069") {
		t.Fatal("cross-referenced record became generation evidence")
	}
}

// A report whose title names no CVE declares no subject itself, so the
// extraction's confirmed subjects decide which records are primary.
func TestUndeclaredSubjectsComeFromConfirmedExtraction(t *testing.T) {
	item := crossRefItem("ExampleCo Warns of Exploited Mail Server Zero-Day")
	brief := crossRefBrief(t)
	for _, tc := range []struct {
		name       string
		extraction *ExtractionResult
		want       []string
	}{
		{"extraction names only the subject", &ExtractionResult{CVEs: []string{crossRefSubjectCVE}}, []string{crossRefSubjectCVE}},
		{"extraction names both", &ExtractionResult{CVEs: []string{crossRefSubjectCVE, crossRefReferencedCVE}}, []string{crossRefReferencedCVE, crossRefSubjectCVE}},
		{"extraction names none", &ExtractionResult{}, nil},
		{"no extraction", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := groundingPrimaryCVEs(item, tc.extraction, brief); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("primary CVEs = %v, want %v", got, tc.want)
			}
		})
	}
	p := &Pipeline{cveVerifier: crossRefVerifier(t)}
	got := briefProducts(t, p.injectSourceRanges(brief, item, &ExtractionResult{CVEs: []string{crossRefSubjectCVE}}))
	if !reflect.DeepEqual(got, []string{crossRefSubjectScope}) {
		t.Fatalf("affected_products = %q, want only the source's own scope", got)
	}
}

// Authoritative advisories mark their body CVEs as subjects; each of them
// keeps supplying its record, as vendor roundups rely on.
func TestAuthoritativeBodyCVEsRemainPrimary(t *testing.T) {
	item := crossRefItem("ExampleCo December Security Update")
	item.Source, item.BodyCVEsAreSubjects = "msrc", true
	if got, want := groundingPrimaryCVEs(item, nil, crossRefBrief(t)), []string{crossRefReferencedCVE, crossRefSubjectCVE}; !reflect.DeepEqual(got, want) {
		t.Fatalf("primary CVEs = %v, want %v", got, want)
	}
	p := &Pipeline{cveVerifier: crossRefVerifier(t)}
	got := briefProducts(t, p.injectSourceRanges(crossRefBrief(t), item, nil))
	for _, product := range crossRefReferencedProducts {
		if !slices.Contains(got, product) {
			t.Fatalf("authoritative body CVE lost its record product %q: %q", product, got)
		}
	}
}

// crossRefValidatedBrief is the brief as enrichment receives it: validation
// has mirrored every CVE the brief mentions into its cves list.
func crossRefValidatedBrief(t *testing.T) string {
	t.Helper()
	validated, _, err := NewBriefValidator().Validate(crossRefBrief(t))
	if err != nil {
		t.Fatal(err)
	}
	return validated
}

func listedCVE(briefYAML, id string) (BundleCVE, bool) {
	for _, cve := range structuredCVEsFromBrief(briefYAML) {
		if cve.ID == id {
			return cve, true
		}
	}
	return BundleCVE{}, false
}

// The cross-referenced CVE is in CISA KEV with its own CVSS score and CPEs.
// It stays listed as a mention, but its registry data describes another
// vulnerability: applying it would mark this brief exploited on that
// vulnerability's evidence.
func TestCrossReferencedCVEDoesNotLendItsRegistryData(t *testing.T) {
	e := NewCVEEnricher(crossRefVerifier(t))
	enriched, _ := e.EnrichSubjects(crossRefValidatedBrief(t), map[string]bool{crossRefSubjectCVE: true})
	if _, ok := listedCVE(enriched, crossRefSubjectCVE); !ok {
		t.Fatalf("subject CVE lost from the brief's cves:\n%s", enriched)
	}
	if referenced, _ := listedCVE(enriched, crossRefReferencedCVE); referenced.CVSS != 0 || referenced.KEV {
		t.Errorf("cross-referenced CVE lent its registry data: %+v", referenced)
	}
	if confirmedExploitationEvidence(enriched) {
		t.Error("cross-referenced CVE's KEV listing became this brief's exploitation evidence")
	}
	if cpes := yamlStringList(parseBriefFrontmatter(enriched)["cpes"]); len(cpes) != 0 {
		t.Errorf("cross-referenced CVE's CPEs entered the brief: %q", cpes)
	}
}

// The restriction must not cost a subject its own registry data.
func TestSubjectCVEKeepsItsRegistryData(t *testing.T) {
	e := NewCVEEnricher(crossRefVerifier(t))
	enriched, _ := e.EnrichSubjects(crossRefValidatedBrief(t), map[string]bool{crossRefReferencedCVE: true})
	if subject, _ := listedCVE(enriched, crossRefReferencedCVE); subject.CVSS != 8.1 || !subject.KEV {
		t.Fatalf("subject CVE lost its registry data: %+v", subject)
	}
	if !confirmedExploitationEvidence(enriched) {
		t.Fatal("subject CVE's KEV listing no longer marks the brief exploited")
	}
}

// With no subject the brief names there is nothing to restrict to, and every
// recorded CVE the brief mentions is enriched as before.
func TestEnrichSubjectsWithoutANamedSubjectEnrichesRecordedMentions(t *testing.T) {
	e := NewCVEEnricher(crossRefVerifier(t))
	for name, subjects := range map[string]map[string]bool{"no subjects": nil, "subject the brief does not name": {"CVE-2099-7999": true}} {
		t.Run(name, func(t *testing.T) {
			enriched, _ := e.EnrichSubjects(crossRefValidatedBrief(t), subjects)
			if mention, _ := listedCVE(enriched, crossRefReferencedCVE); mention.CVSS != 8.1 || !mention.KEV {
				t.Fatalf("recorded mention lost its registry data: %+v", mention)
			}
		})
	}
}

type crossRefLLM struct {
	noopLLM
	t          *testing.T
	extraction ExtractionResult
	assembly   string
	grounded   []string
}

func (c *crossRefLLM) GenerateJSON(_ context.Context, _, _ string, out any) error {
	switch v := out.(type) {
	case *QualityScore:
		*v = QualityScore{Credibility: 5, Actionability: 5, Novelty: 5}
	case *ExtractionResult:
		*v = c.extraction
	default:
		return fmt.Errorf("unexpected JSON type %T", out)
	}
	return nil
}

func (c *crossRefLLM) GenerateStructured(_ context.Context, prompt, _ string, _ *llm.Schema, out any) error {
	switch out.(type) {
	case *generatedBrief:
		c.assembly = prompt
		return structuredFromText(crossRefBrief(c.t), out)
	case *groundingReport:
		c.grounded = append(c.grounded, prompt)
		return nil
	default:
		return fmt.Errorf("unexpected structured type %T", out)
	}
}

// processCrossRefReport runs the cross-referencing report through the whole
// pipeline and returns the stub model and the resulting draft.
func processCrossRefReport(t *testing.T, db *storage.DB, extractedCVEs ...string) (*crossRefLLM, *storage.Draft) {
	t.Helper()
	client := &crossRefLLM{t: t, extraction: ExtractionResult{
		CVEs: extractedCVEs, AffectedVendors: []string{"ExampleCo"}, AffectedProducts: []string{crossRefSubjectScope},
		Summary: "ExampleCo confirmed exploitation of a mail server zero-day.",
	}}
	p := New(Config{DB: db, RulesLLMClient: pathRule{}, LLMClient: client, Logger: quietLogger(), QualityThreshold: 1})
	p.cveVerifier = crossRefVerifier(t)
	p.cveEnricher = NewCVEEnricher(p.cveVerifier)
	item := crossRefDeclaredItem()
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	entries, err := db.FindBySourceID(item.SourceID)
	if err != nil || len(entries) == 0 {
		t.Fatalf("no draft indexed for the report: entries=%v err=%v", entries, err)
	}
	draft, err := db.GetDraft(entries[0].DraftID)
	if err != nil || draft == nil {
		t.Fatalf("draft: %v %v", draft, err)
	}
	return client, draft
}

// End to end: the report that was quarantined becomes a draft about its own
// CVE, even when the extraction model lists the cross-referenced CVE too.
func TestCrossReferencingReportBecomesADraftAboutItsSubject(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	client, draft := processCrossRefReport(t, db, crossRefSubjectCVE, crossRefReferencedCVE)
	if len(client.grounded) != 1 {
		t.Fatalf("grounding checks = %d, want 1", len(client.grounded))
	}
	for stage, prompt := range map[string]string{"assembly": client.assembly, "grounding": client.grounded[0]} {
		if strings.Contains(prompt, "15.01.2507.069") {
			t.Errorf("%s prompt carries the cross-referenced record", stage)
		}
	}
	if got := briefProducts(t, draft.BriefYAML); !reflect.DeepEqual(got, []string{crossRefSubjectScope}) {
		t.Errorf("draft affected_products = %q", got)
	}
	if _, ok := listedCVE(draft.BriefYAML, crossRefSubjectCVE); !ok {
		t.Errorf("draft does not list its subject CVE:\n%s", draft.BriefYAML)
	}
	if referenced, _ := listedCVE(draft.BriefYAML, crossRefReferencedCVE); referenced.CVSS != 0 || referenced.KEV {
		t.Errorf("draft took registry data from the cross-referenced CVE: %+v", referenced)
	}
	if confirmedExploitationEvidence(draft.BriefYAML) {
		t.Error("draft took exploitation evidence from the cross-referenced CVE's KEV listing")
	}
}

// Earlier coverage of the cross-referenced CVE is not a second source for the
// new vulnerability.
func TestCrossReferencedCVECoverageDoesNotCorroborateTheBrief(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	for _, source := range []string{"nvd", "msrc"} {
		entry := &storage.ContentIndexEntry{CVEID: crossRefReferencedCVE, DraftID: "earlier-" + source, SourceID: source + ":earlier", Source: source, TitleHash: "earlier-" + source, CreatedAt: time.Now()}
		if err := db.IndexContent(entry); err != nil {
			t.Fatal(err)
		}
	}
	_, draft := processCrossRefReport(t, db, crossRefSubjectCVE)
	if strings.Contains(draft.BriefYAML, "Corroborated by at least two distinct sources") {
		t.Fatalf("coverage of the cross-referenced CVE corroborated the brief:\n%s", draft.BriefYAML)
	}
}
