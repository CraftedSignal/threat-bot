package pipeline

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"gopkg.in/yaml.v3"
)

// A news report states the CVSS score next to the CVE it is about ("tracked as
// CVE-2026-145693 (CVSS score: 9.3)"). The checker holds a brief whose label
// disagrees with that score, and the repair step rewrites the label with the
// rest of the brief, so the label is the stated band, set by code.
func TestBriefTakesTheCVSSBandItsSourceStatesForItsSubject(t *testing.T) {
	p := &Pipeline{cveVerifier: crossRefVerifier(t)}
	item := crossRefDeclaredItem()
	for _, model := range []string{"medium", "high", "critical"} {
		got, basis := severityAndBasis(t, p.normalizeSeverity(setBriefSeverity(crossRefBrief(t), model), item, nil))
		if got != "critical" || basis.Kind != SeveritySourceCVSS || basis.Rule != "source-stated-cvss-band/v1" || basis.Value != "critical" || basis.Source != item.Source {
			t.Errorf("model label %q: severity=%q basis=%+v, want critical from the score the source states", model, got, basis)
		}
	}
}

func statedCVSSItem(title, content string) scraper.RawItem {
	return scraper.RawItem{SourceID: "news:stated-cvss", Source: "the-hacker-news", Title: title, URL: "https://news.example/report", Content: content, Enriched: true}
}

const statedCVSSBrief = "title: 'Example Server: request smuggling (CVE-2099-7001)'\nseverity: low\ncves:\n  - CVE-2099-7001\n"

func TestSourceStatedCVSSForms(t *testing.T) {
	for statement, want := range map[string]string{
		"CVE-2099-7001 (CVSS score: 9.3)":                    "critical",
		"CVE-2099-7001 (CVSS score of 8.8)":                  "high",
		"CVE-2099-7001 (CVSS 6.5)":                           "medium",
		"CVE-2099-7001 (CVSS: 3.5)":                          "low",
		"CVE-2099-7001 (CVSS score: 4.0)":                    "medium",
		"CVE-2099-7001 (CVSS 10)":                            "critical",
		"CVE-2099-7001 (CVSS v3.1: 9.8)":                     "critical",
		"CVE-2099-7001 (CVSS v4 score: 7.0)":                 "high",
		"CVE-2099-7001 (CVSSv3 base score 4.0/10)":           "medium",
		"cve-2099-7001 [cvss score: 10.0]":                   "critical",
		"CVE-2099-7001 (CVSS score: 9.3, critical)":          "critical",
		"CVE-2099-7001\u00a0(CVSS\u00a0score:\u00a09.3)":     "critical",
		"CVE-2099-7001 (CVSS 4.0 score: 9.3)":                "critical",
		"CVE-2099-7001 (CVSS 3.1: 9.8)":                      "critical",
		"CVE-2099-7001 (CVSS score: 7.5 out of 10)":          "high",
		"CVE-2099-7001 (CVSS score: 9.8, Critical severity)": "critical",
	} {
		item := statedCVSSItem("Example Server flaw CVE-2099-7001 disclosed", "The flaw is tracked as "+statement+" and affects Example Server.")
		got, basis := severityAndBasis(t, (&Pipeline{}).normalizeSeverity(statedCVSSBrief, item, nil))
		if got != want || basis.Kind != SeveritySourceCVSS {
			t.Errorf("%q: severity=%q basis=%+v, want %s from the stated score", statement, got, basis, want)
		}
	}
}

// The score has to be the one the source attaches to the brief's subject. A
// score it cannot attribute, or subjects whose scores disagree, leave the
// label to the model as before.
func TestSourceStatedCVSSLeavesTheLabelWhenItCannotBeAttributed(t *testing.T) {
	const subject = "Example Server flaw CVE-2099-7001 disclosed"
	twoBrief := "title: 'Example Server: two flaws (CVE-2099-7001, CVE-2099-7002)'\nseverity: low\ncves:\n  - CVE-2099-7001\n  - CVE-2099-7002\n"
	for name, c := range map[string]struct {
		item  scraper.RawItem
		brief string
	}{
		"no score":                        {statedCVSSItem(subject, "CVE-2099-7001 affects Example Server."), statedCVSSBrief},
		"score of a cross-referenced CVE": {statedCVSSItem(subject, "CVE-2099-7001 is exploited. The mitigation for CVE-2099-6001 (CVSS score: 8.1) applies."), statedCVSSBrief},
		"score not attached to the CVE":   {statedCVSSItem(subject, "CVE-2099-7001 affects Example Server. Its CVSS score is 9.3."), statedCVSSBrief},
		"two bands for one CVE":           {statedCVSSItem(subject, "CVE-2099-7001 (CVSS score: 9.3) was first rated lower: CVE-2099-7001 (CVSS score: 8.1)."), statedCVSSBrief},
		"score outside the scale":         {statedCVSSItem(subject, "CVE-2099-7001 (CVSS score: 93) affects Example Server."), statedCVSSBrief},
		"a CVSS version, not a score":     {statedCVSSItem(subject, "CVE-2099-7001 (CVSS 3.1 vector AV:N/AC:L) affects Example Server."), statedCVSSBrief},
		"a bare CVSS version":             {statedCVSSItem(subject, "CVE-2099-7001 (CVSS 4.0) affects Example Server."), statedCVSSBrief},
		"a bare CVSS version, joined":     {statedCVSSItem(subject, "CVE-2099-7001 (CVSS4) affects Example Server."), statedCVSSBrief},
		"a CVSS version tag":              {statedCVSSItem(subject, "CVE-2099-7001 (CVSS:3.1) affects Example Server."), statedCVSSBrief},
		"a CVSS version after a colon":    {statedCVSSItem(subject, "CVE-2099-7001 (CVSS: 4.0) affects Example Server."), statedCVSSBrief},
		"a CVSS vector":                   {statedCVSSItem(subject, "CVE-2099-7001 (CVSS:4.0/AV:N/AC:L/AT:N/PR:N) affects Example Server."), statedCVSSBrief},
		"a version run into a digit":      {statedCVSSItem(subject, "CVE-2099-7001 (CVSS 38) affects Example Server."), statedCVSSBrief},
		"a version run into a score":      {statedCVSSItem(subject, "CVE-2099-7001 (CVSS 3.19.8) affects Example Server."), statedCVSSBrief},
		"scores of two versions":          {statedCVSSItem(subject, "CVE-2099-7001 (CVSSv3: 7.5, CVSSv4: 9.3) affects Example Server."), statedCVSSBrief},
		"a version before the score":      {statedCVSSItem(subject, "CVE-2099-7001 (CVSS 4.0, 9.3) affects Example Server."), statedCVSSBrief},
		"an older version before a score": {statedCVSSItem(subject, "CVE-2099-7001 (CVSS 3.1, 9.8) affects Example Server."), statedCVSSBrief},
		"a version before a vector":       {statedCVSSItem(subject, "CVE-2099-7001 (CVSS 3.1; AV:N/AC:L/PR:N) affects Example Server."), statedCVSSBrief},
		"a list of scores":                {statedCVSSItem(subject, "CVE-2099-7003, CVE-2099-7002 and CVE-2099-7001 (CVSS scores: 5.3, 6.5 and 9.8) affect Example Server."), statedCVSSBrief},
		"two scores for one CVE":          {statedCVSSItem(subject, "CVE-2099-7001 (CVSS v2 score: 5.0, CVSS v3 score: 9.8) affects Example Server."), statedCVSSBrief},
		"a score on the next line":        {statedCVSSItem(subject, "Example Server: CVE-2099-7001\n(CVSS 5.3) Example Client: CVE-2099-6001"), statedCVSSBrief},
		"subjects in different bands":     {statedCVSSItem("Example Server flaws CVE-2099-7001 and CVE-2099-7002", "CVE-2099-7001 (CVSS score: 9.8) and CVE-2099-7002 (CVSS score: 6.5)."), twoBrief},
		"one subject without a score":     {statedCVSSItem("Example Server flaws CVE-2099-7001 and CVE-2099-7002", "CVE-2099-7001 (CVSS score: 9.8) and CVE-2099-7002."), twoBrief},
		"subject the brief does not name": {statedCVSSItem(subject, "CVE-2099-7001 (CVSS score: 9.3)."), "title: 'Example Server: request smuggling'\nseverity: low\n"},
	} {
		if got, basis := severityAndBasis(t, (&Pipeline{}).normalizeSeverity(c.brief, c.item, nil)); got != "low" || basis.Kind != SeverityModelInference {
			t.Errorf("%s: severity=%q basis=%+v, want the model label kept", name, got, basis)
		}
	}
	agreeing := statedCVSSItem("Example Server flaws CVE-2099-7001 and CVE-2099-7002", "CVE-2099-7001 (CVSS score: 9.8) and CVE-2099-7002 (CVSS score: 9.1).")
	if got, basis := severityAndBasis(t, (&Pipeline{}).normalizeSeverity(twoBrief, agreeing, nil)); got != "critical" || basis.Kind != SeveritySourceCVSS {
		t.Errorf("subjects in one band: severity=%q basis=%+v, want critical", got, basis)
	}
}

// Ratings a source gives in its own structured data or title, the record band
// of an exploit tracker, and the pipeline's rumour label keep their precedence.
func TestSourceStatedCVSSKeepsExistingPrecedence(t *testing.T) {
	const stated = "CVE-2099-7001 (CVSS score: 9.3) affects Example Server."
	brief := "title: 'Example Server: request smuggling (CVE-2099-7001)'\nseverity: high\ncves:\n  - CVE-2099-7001\n"
	p := statedSeverityPipeline(map[string]float64{"CVE-2099-7001": 7.5})
	for name, c := range map[string]struct {
		item  scraper.RawItem
		brief string
		want  string
	}{
		"advisory data":       {scraper.RawItem{Source: "nvd", Title: "CVE-2099-7001", Content: stated, Metadata: map[string]string{"cve": "CVE-2099-7001", "cvss": "5.0"}}, brief, "medium"},
		"CERT-Bund rating":    {scraper.RawItem{Source: "bsi", Title: "[NEU] [mittel] Example Server: Schwachstelle CVE-2099-7001", Content: stated}, brief, "medium"},
		"exploit tracker":     {scraper.RawItem{Source: "sploitus", Title: "Exploit for CVE-2099-7001", Content: stated}, brief, "high"},
		"pipeline rumour":     {statedCVSSItem("Example Server flaw CVE-2099-7001 disclosed", stated), strings.Replace(brief, "severity: high", "severity: rumour", 1), "rumour"},
		"news without a rule": {statedCVSSItem("Example Server flaw CVE-2099-7001 disclosed", "CVE-2099-7001 affects Example Server."), brief, "high"},
	} {
		if got, _ := severityAndBasis(t, p.normalizeSeverity(c.brief, c.item, nil)); got != c.want {
			t.Errorf("%s: severity=%q, want %q", name, got, c.want)
		}
	}
}

// Advisories rate on their own scale, and exploit trackers and KEV entries
// take their label from records or operational judgement. A score quoted in
// their text does not replace that handling; only reports do.
func TestSourceStatedCVSSAppliesOnlyToReports(t *testing.T) {
	const stated = "CVE-2099-7001 (CVSS score: 6.5) affects Example Server."
	exploited := "title: 'Example Server: request smuggling (CVE-2099-7001)'\nseverity: critical\ncves:\n  - CVE-2099-7001\nexploitation_evidence:\n  status: confirmed_active\n  source_url: https://vendor.example/advisory\n"
	plain := "title: 'Example Server: request smuggling (CVE-2099-7001)'\nseverity: high\ncves:\n  - CVE-2099-7001\n"
	p := statedSeverityPipeline(map[string]float64{"CVE-2099-7001": 6.5})
	for name, c := range map[string]struct {
		item  scraper.RawItem
		brief string
		want  string
	}{
		"exploit tracker, exploited": {scraper.RawItem{Source: "sploitus", Title: "Exploit for CVE-2099-7001", Content: stated}, exploited, "critical"},
		"KEV entry":                  {scraper.RawItem{Source: "cisa-kev", Title: "CVE-2099-7001 Example Server", Content: stated, Metadata: map[string]string{"cve": "CVE-2099-7001"}}, exploited, "critical"},
		"vendor advisory":            {scraper.RawItem{Source: "msrc", Title: "CVE-2099-7001 Example Server Elevation of Privilege", Content: stated}, plain, "high"},
		"CERT advisory":              {scraper.RawItem{Source: "ncsc-nl", Title: "Advisory for CVE-2099-7001", Content: stated}, plain, "high"},
		"news report":                {scraper.RawItem{Source: "securityweek", Title: "Example Server flaw CVE-2099-7001 exploited", Content: stated}, exploited, "medium"},
		"research blog":              {scraper.RawItem{Source: "rapid7", Title: "Example Server flaw CVE-2099-7001", Content: stated}, plain, "medium"},
		"social post":                {scraper.RawItem{Source: "reddit-netsec", Title: "Example Server flaw CVE-2099-7001", Content: stated}, plain, "medium"},
		"CVE in feed metadata":       {scraper.RawItem{Source: "securityweek", Title: "Example Server flaw exploited", Content: stated, Metadata: map[string]string{"cves": "CVE-2099-7001"}}, plain, "medium"},
		// A source the authority table does not list is of unknown kind; an
		// unlisted vendor advisory feed must not be read as a report.
		"unlisted source":       {scraper.RawItem{Source: "example-blog", Title: "Example Server flaw CVE-2099-7001", Content: stated}, plain, "high"},
		"unlisted vendor feed":  {scraper.RawItem{Source: "palo-alto-networks", Title: "CVE-2099-7001 Example Server: request smuggling", Content: stated}, plain, "high"},
		"detection rule":        {scraper.RawItem{Source: "sigma-hq", Title: "Example Server exploitation of CVE-2099-7001", Content: stated, SigmaRule: &scraper.SigmaRule{Level: "high"}}, plain, "high"},
		"detection rule source": {scraper.RawItem{Source: "elastic", Title: "Example Server exploitation of CVE-2099-7001", Content: stated}, plain, "high"},
		// The article declares no CVE, so its subjects come from the extraction
		// model. A score quoted for a CVE it picked can belong to a comparison.
		"subject picked by extraction": {scraper.RawItem{Source: "securityweek", Title: "Example Server flaw exploited", Content: stated}, plain, "high"},
	} {
		if got, basis := severityAndBasis(t, p.normalizeSeverity(c.brief, c.item, &ExtractionResult{CVEs: []string{"CVE-2099-7001"}})); got != c.want {
			t.Errorf("%s: severity=%q basis=%+v, want %q", name, got, basis, c.want)
		}
	}
}

const statedCVSSUnsupportedClaim = "Attackers obtained domain administrator rights."

// statedCVSSLLM models the 2026-12-07 hold: the first check rejects one claim,
// the repair rewrites the brief with a lower label, and the checker rejects any
// label it can see that is below the score the source states.
type statedCVSSLLM struct {
	crossRefLLM
	repairs int
}

func (c *statedCVSSLLM) brief(severity string, withClaim bool) string {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(crossRefBrief(c.t)), &doc); err != nil {
		c.t.Fatal(err)
	}
	doc["severity"] = severity
	if withClaim {
		content, _ := doc["content"].(string)
		doc["content"] = strings.Replace(content, "\n\n## Recommendation", " "+statedCVSSUnsupportedClaim+"\n\n## Recommendation", 1)
	}
	raw, err := yaml.Marshal(doc)
	if err != nil {
		c.t.Fatal(err)
	}
	return string(raw)
}

func (c *statedCVSSLLM) GenerateStructured(_ context.Context, prompt, _ string, _ *llm.Schema, out any) error {
	switch v := out.(type) {
	case *generatedBrief:
		return structuredFromText(c.brief("critical", true), out)
	case *groundingReport:
		c.grounded = append(c.grounded, prompt)
		switch {
		case strings.Contains(prompt, statedCVSSUnsupportedClaim):
			v.Issues = []groundingIssue{{Kind: groundingKindUnsupported, Field: "content", BriefQuote: statedCVSSUnsupportedClaim, Reason: "The source does not describe domain administrator access."}}
		case strings.Contains(prompt, "severity: medium"):
			v.Issues = []groundingIssue{{Kind: groundingKindUnsupported, Field: "severity", BriefQuote: "medium", Reason: "The source explicitly states a CVSS score of 9.3 for " + crossRefSubjectCVE + ", which corresponds to a 'Critical' severity rating, whereas the brief classifies it as 'medium'."}}
		}
		return nil
	case *revisedBrief:
		c.repairs++
		return structuredFromText(c.brief("medium", false), out)
	default:
		return fmt.Errorf("unexpected structured type %T", out)
	}
}

func TestRepairedLabelBelowTheStatedScoreDoesNotHoldTheBrief(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	client := &statedCVSSLLM{crossRefLLM: crossRefLLM{t: t, extraction: ExtractionResult{
		CVEs: []string{crossRefSubjectCVE}, AffectedVendors: []string{"ExampleCo"}, AffectedProducts: []string{crossRefSubjectScope},
		Summary: "ExampleCo confirmed exploitation of a mail server zero-day.",
	}}}
	p := New(Config{DB: db, RulesLLMClient: pathRule{}, LLMClient: client, Logger: quietLogger(), QualityThreshold: 1})
	p.cveVerifier = crossRefVerifier(t)
	p.cveEnricher = NewCVEEnricher(p.cveVerifier)
	item := crossRefDeclaredItem()
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	if client.repairs != 1 || len(client.grounded) != 2 {
		t.Fatalf("repairs=%d checks=%d, want one repair between two checks", client.repairs, len(client.grounded))
	}
	entries, err := db.FindBySourceID(item.SourceID)
	if err != nil || len(entries) == 0 {
		reason, held, _ := db.PipelineQuarantineReason(item.SourceID)
		t.Fatalf("the report did not become a draft: entries=%v err=%v quarantined=%v reason=%q", entries, err, held, reason)
	}
	draft, err := db.GetDraft(entries[0].DraftID)
	if err != nil || draft == nil {
		t.Fatalf("draft: %v %v", draft, err)
	}
	// A label set from the source's own score is not a model claim, so the
	// recheck is not asked to judge it.
	if strings.Contains(client.grounded[1], "\nseverity:") {
		t.Errorf("the recheck was shown the stated label as a model claim:\n%s", client.grounded[1])
	}
	if got, _ := severityAndBasis(t, draft.BriefYAML); got != "critical" {
		t.Errorf("draft severity=%q, want critical from the stated score", got)
	}
}
