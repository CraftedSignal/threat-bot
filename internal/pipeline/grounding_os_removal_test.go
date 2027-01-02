package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// Retained CNA738d51f0f5c8655774d3bd8e7021d3534ab8dd1f2f11377b3d4eeb3845855b70:
// /containers/cna/title and /containers/cna/solutions/0/value, fetched2026-12-28.
// https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/159xxx/CVE-2026-159183.json
// Safe excerpts only. The older retained assembly had no affected_os; adding
// Perl below reproduces the log-proven later defect, not its full live payload.
const osIncidentSource = "SQL::Abstract versions from 1.69 before 2.000004 for Perl allow SQL injection via a hashref column value in insert and update.\nUpgrade to SQL-Abstract 2.000004 or later."

const osIncidentBrief = `id: brief-2026-12-28-sql-abstract-os
slug: 2026-12-sql-abstract-os
title: SQL::Abstract SQL injection (CVE-2026-159183)
summary: SQL::Abstract versions from 1.69 before 2.000004 are affected.
severity: high
published_at: 2026-12-28T00:00:00Z
content: SQL::Abstract versions from 1.69 before 2.000004 are affected by CVE-2026-159183. Upgrade to SQL-Abstract 2.000004 or later.
affected_products: [SQL::Abstract]
affected_os: [Perl]
cves: [CVE-2026-159183]
action_plan:
  immediate_actions:
    - action: Upgrade to SQL-Abstract 2.000004 or later.
      evidence: Versions before 2.000004 are affected.
`

func osIncidentFinding() groundingIssue {
	return groundingIssue{Kind: groundingKindUnsupported, Field: "affected_os", BriefQuote: "Perl", Reason: `The source describes Perl as the programming language that SQL::Abstract is written for ("for Perl"), not as an affected operating system.`}
}

// Failure ledger before the repair: language metadata survives both model
// rewrite and the final check; a pending paid report must not cause eager
// cleanup; a recheck must not repeat its initial check/repair on restart; source,
// products, content and unrelated OS entries must survive exact entry deletion.
// This drives normal durable ingestion -> checkpoint resume -> one Process.
func TestPerlOperatingSystemFindingThroughNormalSQLitePipeline(t *testing.T) {
	for _, stage := range []string{"grounding", "grounding_recheck"} {
		for _, pendingFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/pending-%v", stage, pendingFirst), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "incident.db")
				db, err := storage.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = db.Close() }()
				brief, repaired := osIncidentBrief, osIncidentBrief
				const invented = " The source establishes an unrelated kernel vulnerability."
				reports := []groundingReport{{Issues: []groundingIssue{osIncidentFinding()}}, {Issues: []groundingIssue{osIncidentFinding()}}}
				if stage == "grounding_recheck" {
					brief = strings.Replace(brief, "content: ", "content: "+strings.TrimSpace(invented)+" ", 1)
					reports[0] = groundingReport{Issues: []groundingIssue{{Kind: groundingKindUnsupported, Field: "content", BriefQuote: strings.TrimSpace(invented), Reason: "The source describes no kernel vulnerability."}}}
				}
				var stages, exactInputs []string
				pending := pendingFirst
				client := referenceTestLLM{respond: func(ctx context.Context, prompt, system string, schema *llm.Schema, out any) error {
					callStage := llm.CallMetadataFromContext(ctx).Stage
					stages = append(stages, callStage)
					if _, ok := out.(*groundingReport); ok {
						if callStage == stage {
							raw, _ := json.Marshal(schema)
							exactInputs = append(exactInputs, fmt.Sprintf("%x", sha256.Sum256([]byte(prompt+"\x00"+system+"\x00"+string(raw)))))
							if pending {
								return &llm.PendingBatchError{Keys: []string{"retained-os-" + stage}}
							}
						}
						if len(reports) == 0 {
							return fmt.Errorf("unexpected additional grounding call")
						}
						*out.(*groundingReport), reports = reports[0], reports[1:]
						return nil
					}
					if system != groundingRepairSystemPrompt {
						return fmt.Errorf("unexpected model stage %q", callStage)
					}
					return structuredFromText(repaired, out)
				}}
				setup := func() *Pipeline {
					gate := paidadmission.New()
					gate.Release()
					p := New(Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 1, RetryBackoff: -time.Second, PaidAdmission: gate})
					p.cveVerifier.cache["CVE-2026-159183"] = &CVEMeta{Exists: true, Verification: CVEVerification{Status: "verified", Source: "cve_program"}, CachedAt: time.Now(), CNAChecked: true, CNAFacts: []cnaSourceFact{{CVEID: "CVE-2026-159183", Product: "SQL::Abstract", Kind: "description", Text: osIncidentSource}}}
					offlineCVELookups(p)
					return p
				}
				item := scraper.RawItem{SourceID: "oss-security:https://seclists.org/oss-sec/2026/q4/1355", Source: "oss-security", Title: "SQL::Abstract (CVE-2026-159183)", URL: "https://seclists.org/oss-sec/2026/q4/1355", Content: osIncidentSource, Enriched: true}
				item.Revision = item.ContentRevision()
				p := setup()
				state := processingCandidate{Item: item, Extraction: &ExtractionResult{AffectedProducts: []string{"SQL::Abstract"}, CVEs: []string{"CVE-2026-159183"}}, BriefYAML: brief, Score: 5, Confidence: 1, PinnedInput: item.EvidenceRevision()}
				if err := p.saveCandidate(p.processingInputKey(item), state, time.Time{}); err != nil {
					t.Fatal(err)
				}
				payload, _ := json.Marshal(item)
				if err := db.CommitIngestion(item.Source, time.Time{}, []storage.IngestionCandidate{{SourceID: item.SourceID, Source: item.Source, Revision: item.Revision, Payload: string(payload)}}); err != nil {
					t.Fatal(err)
				}
				admit := func() {
					rows, err := db.NextIngestionCandidates(1)
					if err != nil || len(rows) != 1 {
						t.Fatalf("normal admission: rows=%d err=%v", len(rows), err)
					}
					var delivered scraper.RawItem
					if err := json.Unmarshal([]byte(rows[0].Payload), &delivered); err != nil {
						t.Fatal(err)
					}
					if err := p.Process(context.Background(), []scraper.RawItem{delivered}); err != nil {
						t.Fatal(err)
					}
				}
				admit()
				if pendingFirst {
					held := retainedCandidate(t, p, item)
					token, err := db.GroundingAttemptToken(item.SourceID, held.GroundingAttemptCount)
					if err != nil || token == "" || token != held.GroundingDeferredReservation || held.GroundingDeferredStage != stage || held.GroundingAttemptCount != 1 || held.GroundingDeferredInputDigest == "" || held.GroundingDeferredScopeDigest == "" || !reflect.DeepEqual(yamlStringList(parseBriefFrontmatter(held.BriefYAML)["affected_os"]), []string{"Perl"}) {
						t.Fatalf("pending result changed OS/round/scope before consumption: token=%q state=%+v err=%v", token, held, err)
					}
					if seen, err := db.HasSeen(item.SourceID); err != nil || seen {
						t.Fatalf("pending candidate consumed: seen=%v err=%v", seen, err)
					}
					if err := db.Close(); err != nil {
						t.Fatal(err)
					}
					db, err = storage.Open(path)
					if err != nil {
						t.Fatal(err)
					}
					pending = false
					p = setup()
					admit()
					if len(exactInputs) != 2 || exactInputs[0] != exactInputs[1] {
						t.Fatalf("paid input/schema changed across restart: %v", exactInputs)
					}
				}
				if reason, quarantined, err := db.PipelineQuarantineReason(item.SourceID); err != nil || quarantined {
					t.Fatalf("sole exact OS finding was not settled: quarantine=%v reason=%q err=%v stages=%v", quarantined, reason, err, stages)
				}
				drafts := 0
				for draft, err := range db.DraftsWithStatus(storage.StatusPending) {
					if err != nil {
						t.Fatal(err)
					}
					drafts++
					doc := parseBriefFrontmatter(draft.BriefYAML)
					if len(yamlStringList(doc["affected_os"])) != 0 || !strings.Contains(fmt.Sprint(doc["content"]), "Upgrade to SQL-Abstract 2.000004 or later.") || !strings.Contains(fmt.Sprint(doc["affected_products"]), "SQL::Abstract") || !strings.Contains(draft.BriefYAML, "CVE-2026-159183") || strings.Contains(fmt.Sprint(doc["content"]), strings.TrimSpace(invented)) {
						t.Fatalf("OS removal altered or invented another claim: %s", draft.BriefYAML)
					}
				}
				wantStages := []string{"grounding"}
				if stage == "grounding_recheck" {
					wantStages = []string{"grounding", "grounding_repair", "grounding_recheck"}
				}
				if pendingFirst {
					wantStages = append(wantStages, stage)
				}
				if drafts != 1 || !reflect.DeepEqual(stages, wantStages) {
					t.Fatalf("draft/stage budget: drafts=%d stages=%v want=%v", drafts, stages, wantStages)
				}
				t.Logf("native normal queue: stage=%s pending_restart=%v draft=%d empty_OS=true exact_input_preserved=true calls=%v", stage, pendingFirst, drafts, stages)
			})
		}
	}
}

// Isolation is needed for malformed YAML nodes the normal validator rejects
// before a checker can see them. Written before the deletion implementation:
// only exact homogeneous, fully attributed unsupported OS atoms may settle.
func TestUnsupportedOperatingSystemEntryRemovalGuards(t *testing.T) {
	finding := func(field, quote, kind string) GroundingFinding {
		return GroundingFinding{Kind: kind, Field: field, BriefQuote: quote, Issue: field + ": unsupported " + quote}
	}
	perl := finding("affected_os", "Perl", groundingKindUnsupported)
	windows := finding("affected_os", "Windows 11", groundingKindUnsupported)
	result := func(fs ...GroundingFinding) *GroundingResult { return ttpResult(fs...) }
	const base = "content: Perl and Windows are also mentioned here.\naffected_products: [Perl]\n"
	for _, tc := range []struct {
		name, yaml string
		result     *GroundingResult
		removed    []string
		kept       []string
	}{
		{"only rejected entry becomes unknown", base + "affected_os: [Perl]\n", result(perl), []string{"Perl"}, nil},
		{"genuine siblings stay", base + "affected_os: [Windows 11, Perl, Linux]\n", result(perl), []string{"Perl"}, []string{"Windows 11", "Linux"}},
		{"all entries explicitly rejected", base + "affected_os: [Perl, Windows 11]\n", result(perl, windows), []string{"Perl", "Windows 11"}, nil},
		{"nil result", base + "affected_os: [Perl]\n", nil, nil, nil},
		{"zero findings", base + "affected_os: [Perl]\n", &GroundingResult{}, nil, nil},
		{"empty metadata", base + "affected_os: []\n", result(perl), nil, nil},
		{"missing metadata", base, result(perl), nil, nil},
		{"empty quote", base + "affected_os: [Perl]\n", result(finding("affected_os", "", groundingKindUnsupported)), nil, nil},
		{"reason names entry but quote does not", base + "affected_os: [Perl]\n", result(finding("affected_os", "Windows", groundingKindUnsupported)), nil, nil},
		{"substring is not an entry", base + "affected_os: [Perl 5]\n", result(perl), nil, nil},
		{"indexed field alone is not authority", base + "affected_os: [Perl]\n", result(finding("affected_os[0]", "Perl", groundingKindUnsupported)), nil, nil},
		{"mixed content finding", base + "affected_os: [Perl]\n", result(perl, finding("content", "Perl", groundingKindUnsupported)), nil, nil},
		{"mixed TTP finding", base + "affected_os: [Perl]\n", result(perl, finding("ttps", "T1059", groundingKindUnsupported)), nil, nil},
		{"material omission cannot delete", base + "affected_os: [Perl]\n", result(finding("affected_os", "Perl", groundingKindMaterialOmission)), nil, nil},
		{"untyped finding cannot delete", base + "affected_os: [Perl]\n", result(finding("affected_os", "Perl", "")), nil, nil},
		{"unaccounted blocker", base + "affected_os: [Perl]\n", &GroundingResult{Findings: []GroundingFinding{perl}, Issues: []string{perl.Issue, "other"}}, nil, nil},
		{"issue correspondence mismatch", base + "affected_os: [Perl]\n", &GroundingResult{Findings: []GroundingFinding{perl}, Issues: []string{"different issue"}}, nil, nil},
		{"duplicate values ambiguous", base + "affected_os: [Perl, Perl]\n", result(perl), nil, nil},
		{"duplicate field ambiguous", base + "affected_os: [Perl]\naffected_os: [Linux]\n", result(perl), nil, nil},
		{"non-string scalar", base + "affected_os: [Perl, 42]\n", result(perl), nil, nil},
		{"mapping node", base + "affected_os: [{name: Perl}]\n", result(perl), nil, nil},
		{"alias node", base + "term: &perl Perl\naffected_os: [*perl]\n", result(perl), nil, nil},
		{"anchored node", base + "affected_os: [&perl Perl]\n", result(perl), nil, nil},
		{"malformed YAML", base + "affected_os: [Perl\n", result(perl), nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trimmed, removed, ok := removeUnsupportedOperatingSystems(tc.yaml, tc.result)
			if ok != (tc.removed != nil) || !reflect.DeepEqual(removed, tc.removed) {
				t.Fatalf("removed=%v ok=%v want=%v", removed, ok, tc.removed)
			}
			if !ok {
				if trimmed != "" {
					t.Fatal("unresolved report returned changed YAML")
				}
				return
			}
			before, after := parseBriefFrontmatter(tc.yaml), parseBriefFrontmatter(trimmed)
			if got := yamlStringList(after["affected_os"]); !reflect.DeepEqual(got, tc.kept) {
				t.Fatalf("remaining OS=%v want=%v", got, tc.kept)
			}
			if len(tc.kept) == 0 {
				if _, present := after["affected_os"]; present {
					t.Fatal("empty OS list must remain unknown, with no replacement")
				}
			}
			delete(before, "affected_os")
			delete(after, "affected_os")
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("another claim changed: before=%v after=%v", before, after)
			}
		})
	}
}
