package pipeline

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// easypanelHunt is how the corrected brief says what to look for. Without a
// rule or a hunt lead a brief that names techniques stays held.
var easypanelHunt = map[string]any{"hunt_leads": []any{map[string]any{
	"lead": "Requests to /ws/serviceLogs with shell syntax in composeInternalService", "data_needed": []string{"web server access log"},
	"evidence": "Performing a manipulation of the argument composeInternalService results in os command injection.",
}}}

// Pre-code incident ledger: exact retained stale YAML must receive a fully
// refreshed, attributed replacement through normal Process, including when
// older than the old seven-day release window. A readiness template, a foreign
// CVE fix, malformed output, outage/cancel, concurrent editor, manual/revision
// owner must never replace it. Source rows/paid context belong to their original
// owners. One Process owns all publication counters; two evidence-key attempts
// survive restart/builds. A successful response is not a factual oracle: below
// the independent source assertions drive the scripted checker.
func TestHeldCorrectionNormalSQLiteProcess(t *testing.T) {
	for _, mode := range []string{"supported", "old-held", "priority-backlog", "confirmation-only", "foreign-fix", "invalid-primary", "grounding-outage", "cancel", "publication-outage", "concurrent-editor", "actual-rocket-review", "mixed-hold"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "native.db")
			db, err := storage.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			raw, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			cve := "CVE-2026-160309"
			if mode == "actual-rocket-review" {
				cve = "CVE-2026-155261"
			}
			bs, err := os.ReadFile("testdata/held-correction/" + cve + "-before.yaml")
			if err != nil {
				t.Fatal(err)
			}
			before := string(bs)
			const finding = "CVE brief requires a substantive recommendation or evidence-backed action plan beyond inventory or verifying usage; include remediation or a concrete step to confirm it"
			if issues := ValidatePublicationConsistency(before); len(issues) != 1 || issues[0] != finding {
				t.Fatalf("actual fixture hold changed: %v", issues)
			}
			notes, _ := json.Marshal([]string{storage.EditorialHoldNotePrefix + finding})
			if mode == "mixed-hold" {
				notes, _ = json.Marshal([]string{storage.EditorialHoldNotePrefix + finding, storage.EditorialHoldNotePrefix + "other finding"})
			}
			age := time.Hour
			if mode == "old-held" {
				age = 30 * 24 * time.Hour
			}
			draft := &storage.Draft{ID: "held", Status: storage.StatusPending, Source: "nvd", SourceIDs: fmt.Sprintf("[%q]", "nvd:"+cve), BriefYAML: before, ValidationNotes: string(notes), CreatedAt: time.Now().UTC().Add(-age)}
			if err := db.CreateDraft(draft); err != nil {
				t.Fatal(err)
			}
			if err := db.MarkSeenRevision("nvd:"+cve, "nvd", cve, "original", "original-evidence"); err != nil {
				t.Fatal(err)
			}
			const advisory = "anssi:https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1756/"
			if err := db.QuarantineGivenUpItem(advisory, "anssi", "whole advisory160325", "original160325paid", "preserved whole-advisory hold", "v39"); err != nil {
				t.Fatal(err)
			}
			if mode == "actual-rocket-review" {
				cp := processingCandidate{RebuildDraftID: "held", ReviewHold: true, Item: scraper.RawItem{SourceID: "pwn-watch:rocket", Source: "pwn-watch"}}
				payload, _ := yaml.Marshal(cp)
				if err := db.PutProcessingCheckpoint(storage.ProcessingCheckpoint{SourceID: cp.Item.SourceID, InputKey: "original", Payload: string(payload)}); err != nil {
					t.Fatal(err)
				}
			}
			sourceDigest := func() string {
				t.Helper()
				h := sha256.New()
				for _, table := range []string{"seen_items", "seen_revisions", "processing_checkpoints", "pipeline_quarantine", "quarantined_items", "grounding_attempts", "source_reviews"} {
					rows, e := raw.Query("SELECT * FROM " + table + " ORDER BY 1")
					if e != nil {
						t.Fatal(e)
					}
					cols, _ := rows.Columns()
					for rows.Next() {
						v := make([]any, len(cols))
						p := make([]any, len(cols))
						for i := range v {
							p[i] = &v[i]
						}
						if e := rows.Scan(p...); e != nil {
							t.Fatal(e)
						}
						b, _ := json.Marshal(v)
						_, _ = h.Write(b)
					}
					_ = rows.Close()
				}
				return fmt.Sprintf("%x", h.Sum(nil))
			}
			if mode == "priority-backlog" {
				for i := 0; i < 40; i++ {
					older := *draft
					older.ID = fmt.Sprintf("old:%03d", i)
					older.CreatedAt = time.Now().Add(-30 * 24 * time.Hour)
					older.BriefYAML = strings.ReplaceAll(before, cve, fmt.Sprintf("CVE-2099-%05d", i+10000))
					older.SourceIDs = fmt.Sprintf("[%q]", fmt.Sprintf("nvd:CVE-2099-%05d", i+10000))
					if err := db.CreateDraft(&older); err != nil {
						t.Fatal(err)
					}
				}
				for _, source := range []string{"nvd", "anssi", "pwn-watch"} {
					if err := db.MarkSeenRevision(source+":"+cve, source, cve, "qualifying", "evidence"); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := raw.Exec(`INSERT INTO content_index(cve_id,draft_id,source_id,source,created_at) VALUES(?,'held',?,'nvd',?)`, cve, "nvd:"+cve, time.Now().Add(-time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
			originalSources := sourceDigest()
			var doc map[string]any
			if err := yaml.Unmarshal(bs, &doc); err != nil {
				t.Fatal(err)
			}
			doc["action_plan"] = easypanelHunt
			doc["content"] = "CERT-FR includes CVE-2026-160309 in CERTFR-2026-AVI-1756 and identifies Easypanel versions before 2.32.2 as affected. The CNA description states versions up to 2.32.0; these scope statements are attributed to their respective sources.\n\n## Recommendation\nUpgrade to Easypanel2.32.2 following the corrective bulletin linked by CERT-FR. The Easypanel July8 release describes security hardening but does not name CVE-2026-160309."
			if mode == "confirmation-only" {
				doc["content"] = publicationString(parseBriefFrontmatter(before)["content"]) + "\n\n## Recommendation\nConfirm the vendor's current remediation guidance before responding."
			}
			if mode == "foreign-fix" {
				doc["content"] = "The vendor explicitly states Easypanel2.32.2 fixes CVE-2026-160325.\n\n## Recommendation\nUpgrade to2.32.2."
				doc["cves"] = []string{"CVE-2026-160325"}
			}
			revisedBytes, _ := yaml.Marshal(doc)
			revised := string(revisedBytes)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			groundingCalls := 0
			pub := &heldCorrectionTestPublisher{fail: mode == "publication-outage"}
			oracle := func(prompt string) error {
				if !strings.Contains(prompt, "CERTFR-2026-AVI-1756") || !strings.Contains(prompt, "2.32.2") {
					return errors.New("complete current evidence absent")
				}
				return nil
			}
			client := heldCorrectionScript{shutdownStageLLM: shutdownStageLLM{generate: func(context.Context, string, string) (string, error) { calls++; return revised, nil }, generateJSON: func(callCtx context.Context, prompt, system string, out any) error {
				calls++
				if mode == "cancel" {
					cancel()
					return callCtx.Err()
				}
				switch v := out.(type) {
				case *QualityScore:
					*v = QualityScore{Credibility: 5, Actionability: 5, Novelty: 5}
				case *ExtractionResult:
					*v = ExtractionResult{CVEs: []string{cve}, AffectedVendors: []string{"Easypanel"}, AffectedProducts: []string{"Easypanel"}, Summary: "CERT-FR lists Easypanel<2.32.2"}
				case *groundingReport:
					groundingCalls++
					if err := oracle(prompt); err != nil {
						return err
					}
					if mode == "grounding-outage" {
						return errors.New("fixture offline provider outage")
					}
					if mode == "concurrent-editor" {
						if _, err := raw.Exec(`UPDATE drafts SET validation_notes='["operator reviewed different content"]' WHERE id='held'`); err != nil {
							t.Fatal(err)
						}
					}
					if mode == "confirmation-only" {
						v.Issues = []groundingIssue{{Kind: "unsupported_claim", Field: "content", Subject: cve, BriefQuote: "No fix is available at this time.", Reason: "CERT-FR links a current corrective bulletin; the retained no-fix claim is stale"}}
					} else {
						*v = groundingReport{}
					}
				default:
					if !strings.Contains(prompt, finding) {
						return errors.New("exact held finding absent from revision request")
					}
					return structuredFromText(revised, out)
				}
				return nil
			}}}
			evidenceCalls := 0
			setup := func() *Pipeline {
				p := New(Config{DB: db, RulesLLMClient: pathRule{}, LLMClient: llm.NewCachedClient(client, "held-native-script", db), Publisher: pub, AutoPublish: true, Build: "native-held-correction", QualityThreshold: 1, Logger: quietLogger(), RetryBackoff: -time.Second})
				offlineCVELookups(p)
				if mode == "priority-backlog" {
					disabled := false
					p.EnableHeldCorrections(NewUnbriefedCVEMonitor(db, config.UnbriefedCVEConfig{Enabled: &disabled, MinAge: time.Minute}, quietLogger()))
				}
				p.heldEvidenceProvider = func(_ context.Context, selected *storage.Draft) (*heldCorrectionEvidence, error) {
					evidenceCalls++
					if mode == "priority-backlog" && evidenceCalls == 1 && selected.ID != "held" {
						t.Fatalf("normal Process visited older hold before qualified target: %s", selected.ID)
					}
					if mode == "invalid-primary" {
						return nil, errors.New("incomplete current primary")
					}
					meta := &CVEMeta{Exists: true, CachedAt: time.Now(), Verification: CVEVerification{Status: "verified", Source: "cve_program"}, CNAChecked: true, Description: "Easypanel before2.32.2 is affected.", CNAFacts: []cnaSourceFact{{CVEID: cve, Product: "Easypanel", Kind: "description", Text: "CNA describes Easypanel up to2.32.0."}}}
					return &heldCorrectionEvidence{Version: 1, Subjects: []string{cve}, Item: scraper.RawItem{SourceID: "nvd:" + cve, Source: "nvd", URL: "https://nvd.nist.gov/vuln/detail/" + cve, Title: "Easypanel vulnerability " + cve, Content: "CERT-FR includes CVE-2026-160309; Easypanel versions before2.32.2 are affected. CERTFR-2026-AVI-1756 links https://easypanel.io/changelog/2-32-2 as corrective bulletin. The July8 vendor release describes security hardening but does not name a CVE.", Metadata: map[string]string{"cve": cve}}, Primary: map[string]*CVEMeta{cve: meta}, Provenance: []heldCorrectionEvidenceSource{{SourceID: advisory, URL: "https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1756/", Revision: "current-authoritative-advisory"}}}, nil
				}
				return p
			}
			var lastErr error
			for cycle := 0; cycle < 3; cycle++ {
				lastErr = setup().Process(ctx, nil)
				if mode == "cancel" {
					break
				}
				if lastErr != nil && mode != "publication-outage" {
					t.Fatalf("cycle%d: %v", cycle, lastErr)
				}
				if cycle == 0 {
					if err := db.Close(); err != nil {
						t.Fatal(err)
					}
					db, err = storage.Open(path)
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			after, err := db.GetDraft("held")
			if err != nil {
				t.Fatal(err)
			}
			wantChanged := mode == "supported" || mode == "old-held" || mode == "priority-backlog" || mode == "publication-outage"
			if got := after.BriefYAML != before; got != wantChanged {
				t.Fatalf("full normal correction=%v want%v calls=%d evidence=%d err=%v", got, wantChanged, calls, evidenceCalls, lastErr)
			}
			if sourceDigest() != originalSources {
				t.Fatal("correction changed original source/paid/review state")
			}
			if wantChanged {
				if !strings.Contains(after.BriefYAML, "CERTFR-2026-AVI-1756") || !strings.Contains(after.BriefYAML, "2.32.2") {
					t.Fatal("accepted stale/foreign factual result")
				}
				if issues := ValidatePublicationConsistency(after.BriefYAML); len(issues) > 0 {
					t.Fatal(issues)
				}
				if after.UpdateCount != 0 || after.ReviewedAt != nil || after.Status != storage.StatusPending {
					t.Fatal("changed first-publication metadata before commit")
				}
			}
			if mode == "actual-rocket-review" || mode == "mixed-hold" {
				if calls != 0 || evidenceCalls != 0 {
					t.Fatalf("operator hold acquired evidence/model work: %d/%d", evidenceCalls, calls)
				}
			}
			if mode == "confirmation-only" && groundingCalls == 0 {
				t.Fatal("locally acceptable but stale remediation skipped factual grounding")
			}
			if wantChanged && groundingCalls == 0 {
				t.Fatal("successful correction skipped grounding")
			}
			if mode == "invalid-primary" && calls != 0 {
				t.Fatal("paid before complete evidence")
			}
			if mode == "publication-outage" && pub.publishes < 1 {
				t.Fatal("accepted correction did not use durable ordinary publisher")
			}
		})
	}
}

type heldCorrectionTestPublisher struct {
	fail      bool
	publishes int
}

func (p *heldCorrectionTestPublisher) Publish(string) error {
	return errors.New("must retain draft completion")
}
func (p *heldCorrectionTestPublisher) PublishDraft(string, string, string) error {
	p.publishes++
	if p.fail {
		return errors.New("fixture publisher unavailable")
	}
	return nil
}
func (p *heldCorrectionTestPublisher) Flush() error                     { return nil }
func (p *heldCorrectionTestPublisher) ValidatePublication(string) error { return nil }

// The generic shutdown fixture intentionally translates legacy flattened
// findings; this incident needs the exact typed source-bound oracle instead.
type heldCorrectionScript struct{ shutdownStageLLM }

func (c heldCorrectionScript) GenerateStructured(ctx context.Context, prompt, system string, schema *llm.Schema, out any) error {
	if _, ok := out.(*groundingReport); ok {
		return c.generateJSON(ctx, prompt, system, out)
	}
	return c.shutdownStageLLM.GenerateStructured(ctx, prompt, system, schema, out)
}
