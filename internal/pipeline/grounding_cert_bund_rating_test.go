package pipeline

import (
	"context"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// The checker reads the advisory title, so it sees the CERT-Bund rating. A
// brief whose severity restates that rating must show it: with the label
// hidden, the checker reported the source's rating as missing from the brief,
// and no repair can add a field the pipeline owns.
func TestGroundingViewShowsTheCertBundRatingLabel(t *testing.T) {
	brief := "title: PJSIP vulnerabilities\nseverity: medium\nseverity_basis:\n  kind: source_severity\n  value: medium\n  rule: cert-bund-rating/v1\n  source: bsi\n"
	view := groundingView(brief, "")
	if !strings.Contains(view, "severity: medium") {
		t.Errorf("the label that restates the title rating is hidden from the checker:\n%s", view)
	}
	if strings.Contains(view, "severity_basis") || strings.Contains(view, "cert-bund-rating") {
		t.Errorf("pipeline provenance reached the checker:\n%s", view)
	}
}

// Every other label the pipeline derives is not a statement the checker can
// read in the item, and stays hidden as before.
func TestGroundingViewKeepsOtherPipelineLabelsHidden(t *testing.T) {
	for _, basis := range []string{
		"kind: source_severity\n  value: high\n  rule: advisory-band/v1",
		"kind: source_cvss\n  value: high\n  rule: advisory-band/v1",
		"kind: source_cvss\n  value: high\n  rule: primary-cve-cvss-band/v1",
		"kind: source_cvss\n  value: high\n  rule: source-stated-cvss-band/v1",
		"kind: operational_policy\n  value: high\n  rule: detector-priority-cap/v1",
		"kind: operational_policy\n  value: high\n  rule: low-urgency-cve/v1",
	} {
		view := groundingView("title: t\nseverity: high\nseverity_basis:\n  "+basis+"\n", "")
		if strings.Contains(view, "severity") {
			t.Errorf("%s: label or basis shown to the checker:\n%s", strings.ReplaceAll(basis, "\n  ", " "), view)
		}
	}
}

// End to end: the brief the checker is asked to judge for a BSI advisory
// carries the title's rating, not the model's label and not the provenance.
func TestPipelineGroundingCheckShowsTheCertBundRating(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	var prompt string
	client := shutdownStageLLM{
		generate: func(context.Context, string, string) (string, error) {
			return strings.Replace(validWindowsPathBriefYAML, "severity: medium", "severity: critical", 1), nil
		},
		generateJSON: func(_ context.Context, p, system string, out any) error {
			switch result := out.(type) {
			case *QualityScore:
				*result = QualityScore{Credibility: 5, Actionability: 5, Novelty: 5}
			case *GroundingResult:
				if system == groundingSystem && prompt == "" {
					prompt = p
				}
				result.Grounded = true
			}
			return nil
		},
	}
	pipe := New(Config{DB: db, LLMClient: client, QualityThreshold: 3, Logger: quietLogger()})
	item := scraper.RawItem{
		SourceID: "bsi:WID-SEC-2026-0001", Source: "bsi", URL: "https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-0001",
		Title:     "[NEU] [mittel] Windows: Schwachstelle ermöglicht Codeausführung",
		Content:   strings.Repeat("Confirmed vendor notice. ", 30),
		SigmaRule: &scraper.SigmaRule{Title: "Rule"},
	}
	if err := pipe.Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	_, brief, found := strings.Cut(prompt, "## Generated Brief (YAML)")
	if !found {
		t.Fatalf("no grounding check was asked for the advisory; prompt:\n%s", prompt)
	}
	if !strings.Contains(brief, "severity: medium") {
		t.Errorf("checker was not shown the rating the title states:\n%s", brief)
	}
	if strings.Contains(brief, "severity: critical") || strings.Contains(brief, "severity_basis") {
		t.Errorf("checker was shown the model's label or the pipeline's provenance:\n%s", brief)
	}
}
