package pipeline

import (
	"bytes"
	"context"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

const (
	ttpRemoteEvidence = "The attack can be executed remotely against the web management interface."
	ttpShellEvidence  = "A crafted filename parameter leads to command injection on the device."
)

func ttpEntryYAML(tactic, technique, subtechnique, evidence string) string {
	entry := "  - tactic_id: " + tactic + "\n    tactic_name: x\n    technique_id: " + technique + "\n    technique_name: x\n"
	if subtechnique != "" {
		entry += "    subtechnique_id: " + subtechnique + "\n    subtechnique_name: x\n"
	}
	return entry + "    evidence: " + evidence + "\n    confidence: 0.6\n"
}

func ttpBrief(entries ...string) string {
	return validWindowsPathBriefYAML + "ttps:\n" + strings.Join(entries, "")
}

func ttpFinding(field, quote string) GroundingFinding {
	issue := field + ": the source does not describe this technique"
	return GroundingFinding{Kind: groundingKindUnsupported, Field: field, BriefQuote: quote, Reason: "the source does not describe this technique", Issue: issue}
}

func ttpResult(findings ...GroundingFinding) *GroundingResult {
	result := &GroundingResult{Findings: findings}
	for _, finding := range findings {
		result.Issues = append(result.Issues, finding.Issue)
	}
	return result
}

func briefMappings(t *testing.T, briefYAML string) []string {
	t.Helper()
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(briefYAML), &doc); err != nil {
		t.Fatal(err)
	}
	mappings := []string{}
	for _, entry := range yamlAnyList(doc["ttps"]) {
		mappings = append(mappings, ttpMapping(entry))
	}
	return mappings
}

// The ways removing a flagged technique mapping in code could go wrong:
// the wrong entry is removed, an entry goes with the sibling that shares its
// tactic or technique, an entry is removed for a finding that is not an
// unsupported mapping, a finding that names no entry is treated as resolved,
// a blocker outside ttps is dropped with it, or another field of the brief
// changes. Every case that cannot name its entries must leave the brief to
// the model repair.
func TestUnsupportedTechniqueMappingIsRemovedInCode(t *testing.T) {
	initialAccess := ttpEntryYAML("TA0001", "T1190", "", ttpRemoteEvidence)
	unixShell := ttpEntryYAML("TA0002", "T1059", "T1059.004", ttpShellEvidence)
	powerShell := ttpEntryYAML("TA0002", "T1059", "T1059.001", "The payload then starts an interactive session on the host.")
	sharedEvidence := ttpEntryYAML("TA0004", "T1068", "", ttpRemoteEvidence)
	validAccountsEntry := ttpEntryYAML("TA0001", "T1078", "", ttpRemoteEvidence)
	bareShell := ttpEntryYAML("TA0002", "T1059", "", "The payload then starts an interactive session on the host.")
	// The checker reads entries with sorted keys, so a quoted entry carries
	// its technique next to its subtechnique.
	wholeUnixShell := "subtechnique_id: T1059.004\n      subtechnique_name: x\n      tactic_id: TA0002\n      tactic_name: x\n      technique_id: T1059\n      technique_name: x"
	contentFinding := GroundingFinding{Kind: groundingKindUnsupported, Field: "content", BriefQuote: "Review Windows process creation telemetry", Issue: "content: unsupported"}
	for _, tc := range []struct {
		name    string
		brief   string
		result  *GroundingResult
		removed []string
		kept    []string
	}{
		{"only mapping, quoted by its evidence", ttpBrief(initialAccess), ttpResult(ttpFinding("ttps", ttpRemoteEvidence)), []string{"TA0001/T1190/"}, []string{}},
		{"only mapping, quote not found in the brief", ttpBrief(initialAccess), ttpResult(ttpFinding("ttps", "")), []string{"TA0001/T1190/"}, []string{}},
		{"subtechnique named by its identifier", ttpBrief(initialAccess, unixShell), ttpResult(ttpFinding("ttps", "technique_id: T1059.004")), []string{"TA0002/T1059/T1059.004"}, []string{"TA0001/T1190/"}},
		{"indexed field with a bare identifier", ttpBrief(initialAccess, unixShell), ttpResult(ttpFinding("ttps[0].technique_id", "T1190")), []string{"TA0001/T1190/"}, []string{"TA0002/T1059/T1059.004"}},
		{"whole entry quoted, sibling subtechnique stays", ttpBrief(initialAccess, unixShell, powerShell), ttpResult(ttpFinding("ttps", wholeUnixShell)), []string{"TA0002/T1059/T1059.004"}, []string{"TA0001/T1190/", "TA0002/T1059/T1059.001"}},
		{"two whole entries quoted", ttpBrief(initialAccess, unixShell, powerShell), ttpResult(ttpFinding("ttps", "tactic_id: TA0001 technique_id: T1190 "+wholeUnixShell)), []string{"TA0001/T1190/", "TA0002/T1059/T1059.004"}, []string{"TA0002/T1059/T1059.001"}},
		{"technique above the only entry that carries it", ttpBrief(initialAccess, unixShell), ttpResult(ttpFinding("ttps", "technique_id: T1059")), []string{"TA0002/T1059/T1059.004"}, []string{"TA0001/T1190/"}},
		{"mapping stated twice", ttpBrief(initialAccess, ttpEntryYAML("TA0001", "T1190", "", ttpShellEvidence), unixShell), ttpResult(ttpFinding("ttps", "T1190")), []string{"TA0001/T1190/", "TA0001/T1190/"}, []string{"TA0002/T1059/T1059.004"}},
		{"technique under two tactics, one quoted", ttpBrief(validAccountsEntry, ttpEntryYAML("TA0004", "T1078", "", ttpShellEvidence)), ttpResult(ttpFinding("ttps", "tactic_id: TA0004 tactic_name: x technique_id: T1078")), []string{"TA0004/T1078/"}, []string{"TA0001/T1078/"}},
		{"subtechnique identifier stored as the technique", ttpBrief(initialAccess, ttpEntryYAML("TA0002", "T1059.004", "", ttpShellEvidence)), ttpResult(ttpFinding("ttps", "technique_id: T1059.004")), []string{"TA0002/T1059.004/"}, []string{"TA0001/T1190/"}},
		{"tactic named by its identifier", ttpBrief(initialAccess, unixShell), ttpResult(ttpFinding("ttps", "tactic_id: TA0001")), []string{"TA0001/T1190/"}, []string{"TA0002/T1059/T1059.004"}},
		{"tactic and technique identifiers together", ttpBrief(unixShell, ttpEntryYAML("TA0004", "T1059", "", "x")), ttpResult(ttpFinding("ttps", "tactic_id: TA0004 technique_id: T1059")), []string{"TA0004/T1059/"}, []string{"TA0002/T1059/T1059.004"}},
		{"evidence sentence of one entry", ttpBrief(initialAccess, unixShell), ttpResult(ttpFinding("ttps", ttpShellEvidence)), []string{"TA0002/T1059/T1059.004"}, []string{"TA0001/T1190/"}},
		{"two findings, two entries", ttpBrief(initialAccess, unixShell, powerShell), ttpResult(ttpFinding("ttps", "T1190"), ttpFinding("ttps", ttpShellEvidence)), []string{"TA0001/T1190/", "TA0002/T1059/T1059.004"}, []string{"TA0002/T1059/T1059.001"}},
		{"two findings about one entry", ttpBrief(initialAccess, unixShell), ttpResult(ttpFinding("ttps", "T1190"), ttpFinding("ttps", ttpRemoteEvidence)), []string{"TA0001/T1190/"}, []string{"TA0002/T1059/T1059.004"}},

		{"technique under two tactics, none quoted", ttpBrief(validAccountsEntry, ttpEntryYAML("TA0004", "T1078", "", ttpShellEvidence)), ttpResult(ttpFinding("ttps", "technique_id: T1078")), nil, nil},
		{"whole subtechnique entry quoted, its technique also mapped on its own", ttpBrief(bareShell, unixShell), ttpResult(ttpFinding("ttps", wholeUnixShell)), nil, nil},
		{"technique quoted, mapped on its own and above a subtechnique", ttpBrief(bareShell, unixShell), ttpResult(ttpFinding("ttps", "tactic_id: TA0002 tactic_name: x technique_id: T1059 technique_name: x")), nil, nil},
		{"technique shared by two subtechnique entries", ttpBrief(initialAccess, unixShell, powerShell), ttpResult(ttpFinding("ttps[1]", "T1059")), nil, nil},
		{"tactic shared by two entries", ttpBrief(initialAccess, unixShell, powerShell), ttpResult(ttpFinding("ttps[1].tactic_id", "tactic_id: TA0002")), nil, nil},
		{"named technique next to one the list does not hold", ttpBrief(initialAccess, unixShell), ttpResult(ttpFinding("ttps", "T1190 T1203")), nil, nil},
		{"evidence sentence shared by two entries", ttpBrief(initialAccess, sharedEvidence), ttpResult(ttpFinding("ttps", ttpRemoteEvidence)), nil, nil},
		{"no quote and several entries", ttpBrief(initialAccess, unixShell), ttpResult(ttpFinding("ttps", "")), nil, nil},
		{"identifier of no entry", ttpBrief(initialAccess, unixShell), ttpResult(ttpFinding("ttps", "T1203")), nil, nil},
		{"only mapping, but the quote names another technique", ttpBrief(initialAccess), ttpResult(ttpFinding("ttps", "T1203")), nil, nil},
		{"tactic of the named technique differs", ttpBrief(initialAccess, unixShell), ttpResult(ttpFinding("ttps", "TA0004 T1059")), nil, nil},
		{"short text that is not an identifier", ttpBrief(initialAccess, unixShell), ttpResult(ttpFinding("ttps", "remotely")), nil, nil},
		{"one resolvable and one unresolvable finding", ttpBrief(initialAccess, unixShell), ttpResult(ttpFinding("ttps", "T1190"), ttpFinding("ttps", "")), nil, nil},
		{"finding outside ttps", ttpBrief(initialAccess), ttpResult(contentFinding), nil, nil},
		{"mapping finding next to another blocker", ttpBrief(initialAccess), ttpResult(ttpFinding("ttps", "T1190"), contentFinding), nil, nil},
		{"material omission on ttps", ttpBrief(initialAccess), ttpResult(GroundingFinding{Kind: groundingKindMaterialOmission, Field: "ttps", SourceQuote: ttpRemoteEvidence, Issue: "ttps: missing"}), nil, nil},
		{"issue without a structured finding", ttpBrief(initialAccess), &GroundingResult{Issues: []string{"ttps: unsupported", "cves: identity absent from source: CVE-2026-0001"}, Findings: []GroundingFinding{ttpFinding("ttps", "T1190")}}, nil, nil},
		{"saved issues without findings", ttpBrief(initialAccess), &GroundingResult{Issues: []string{"ttps: unsupported"}}, nil, nil},
		{"no blocker", ttpBrief(initialAccess), &GroundingResult{Grounded: true}, nil, nil},
		{"brief without ttps", validWindowsPathBriefYAML, ttpResult(ttpFinding("ttps", "T1190")), nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, removed, ok := removeUnsupportedTTPs(tc.brief, tc.result)
			if tc.removed == nil {
				if ok || got != "" || removed != nil {
					t.Fatalf("finding that names no entry was resolved in code: removed=%v brief=%q", removed, got)
				}
				return
			}
			if !ok || !reflect.DeepEqual(removed, tc.removed) {
				t.Fatalf("removed = %v (%v), want %v", removed, ok, tc.removed)
			}
			if kept := briefMappings(t, got); !reflect.DeepEqual(kept, tc.kept) {
				t.Fatalf("kept mappings = %v, want %v", kept, tc.kept)
			}
			var before, after map[string]any
			if err := yaml.Unmarshal([]byte(tc.brief), &before); err != nil {
				t.Fatal(err)
			}
			if err := yaml.Unmarshal([]byte(got), &after); err != nil {
				t.Fatal(err)
			}
			if _, present := after["ttps"]; present != (len(tc.kept) > 0) {
				t.Fatalf("ttps key present = %v with %d kept mappings", present, len(tc.kept))
			}
			delete(before, "ttps")
			delete(after, "ttps")
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("removal changed another field:\nbefore %v\nafter  %v", before, after)
			}
		})
	}
}

// The pipeline hands on what the validator wrote. Removing an entry must
// leave a brief the validator would write the same way, so later text-based
// steps read the format they expect.
func TestTechniqueMappingRemovalKeepsValidatedForm(t *testing.T) {
	validator := NewBriefValidator()
	validated, _, err := validator.Validate(ttpBrief(ttpEntryYAML("TA0001", "T1190", "", ttpRemoteEvidence), ttpEntryYAML("TA0002", "T1059", "T1059.004", ttpShellEvidence)))
	if err != nil {
		t.Fatal(err)
	}
	for _, quote := range []string{"T1059.004", "T1059.004 T1190"} {
		got, _, ok := removeUnsupportedTTPs(validated, ttpResult(ttpFinding("ttps", quote)))
		if !ok {
			t.Fatalf("validated brief not resolved for %q", quote)
		}
		again, notes, err := validator.Validate(got)
		if err != nil || again != got {
			t.Fatalf("removal for %q left a form the validator rewrites (%v, notes %v):\n%s\n---\n%s", quote, err, notes, got, again)
		}
	}
}

// A check that only disputes technique mappings is settled without the repair
// model and without a further check: the checker read the rest of the brief
// and reported nothing else. That holds for the first check and for the
// recheck of a repaired brief. Anything it cannot settle keeps the paid path.
func TestTechniqueMappingFindingSkipsModelRepair(t *testing.T) {
	initialAccess := ttpEntryYAML("TA0001", "T1190", "", ttpRemoteEvidence)
	unixShell := ttpEntryYAML("TA0002", "T1059", "T1059.004", ttpShellEvidence)
	original := ttpBrief(initialAccess, unixShell)
	const checkedContent, repairedContent = "content: Review Windows process creation telemetry for the binary path described by the source.", "content: Review process creation for the binary path described by the source."
	shell := groundingIssue{Kind: groundingKindUnsupported, Field: "ttps", BriefQuote: "technique_id: T1059.004", Reason: "The source describes PHP code execution, not a Unix shell."}
	telemetry := groundingIssue{Kind: groundingKindUnsupported, Field: "content", BriefQuote: "Review Windows process creation telemetry", Reason: "The source names no telemetry."}
	paidRound := []string{"grounding", "grounding_repair", "grounding_recheck"}
	bothMappings := []string{"TA0001/T1190/", "TA0002/T1059/T1059.004"}
	for _, tc := range []struct {
		name     string
		checks   [][]groundingIssue // the first check, then the recheck
		stages   []string
		mappings []string
		content  string
		removed  bool
	}{
		{"mapping named by its identifier", [][]groundingIssue{{shell}}, []string{"grounding"}, []string{"TA0001/T1190/"}, checkedContent, true},
		{"mapping named by the recheck of a repaired brief", [][]groundingIssue{{telemetry}, {shell}}, paidRound, []string{"TA0001/T1190/"}, repairedContent, true},
		{"mapping finding without a matching quote", [][]groundingIssue{{{Kind: groundingKindUnsupported, Field: "ttps", BriefQuote: "not brief text", Reason: "The mapping is unsupported."}}}, paidRound, bothMappings, repairedContent, false},
		{"mapping finding next to a content finding", [][]groundingIssue{{shell, telemetry}}, paidRound, bothMappings, repairedContent, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			// The scripted repair returns the brief unchanged apart from its
			// content, so a paid round is visible only through its stages.
			client := &contractStageLLM{t: t, repair: strings.Replace(original, checkedContent, repairedContent, 1)}
			for _, issues := range tc.checks {
				client.reports = append(client.reports, groundingReport{Issues: issues})
			}
			var logs bytes.Buffer
			p := New(Config{DB: db, LLMClient: client, Logger: slog.New(slog.NewTextHandler(&logs, nil)), MaxGroundingAttempts: 2})
			item := scraper.RawItem{SourceID: "ttp-removal:" + tc.name, Source: "research", URL: "https://vendor.example/advisory", Title: "Windows path detection", Content: strings.Repeat(ttpRemoteEvidence+" "+ttpShellEvidence+" ", 6), Enriched: true}
			state := processingCandidate{Item: item, BriefYAML: original, Score: 5, Confidence: 1, AttemptID: "attempt-1"}
			if err := p.processCandidate(context.Background(), p.processingInputKey(item), state); err != nil {
				t.Fatal(err)
			}
			if strings.Join(client.stages, ",") != strings.Join(tc.stages, ",") {
				t.Fatalf("paid model stages = %v, want %v\n%s", client.stages, tc.stages, logs.String())
			}
			if reason, quarantined, err := db.PipelineQuarantineReason(item.SourceID); err != nil || quarantined {
				t.Fatalf("quarantined = %v (%q, %v)", quarantined, reason, err)
			}
			drafts := 0
			for draft, err := range db.DraftsWithStatus(storage.StatusPending) {
				if err != nil {
					t.Fatal(err)
				}
				drafts++
				if got := briefMappings(t, draft.BriefYAML); !reflect.DeepEqual(got, tc.mappings) {
					t.Fatalf("draft mappings = %v, want %v", got, tc.mappings)
				}
				if !strings.Contains(draft.BriefYAML, tc.content) {
					t.Fatalf("draft does not carry the content of the last checked brief (%q): %s", tc.content, draft.BriefYAML)
				}
			}
			if drafts != 1 {
				t.Fatalf("drafts = %d, want 1\n%s", drafts, logs.String())
			}
			logged := strings.Contains(logs.String(), "removed unsupported technique mappings in code")
			if logged != tc.removed || (tc.removed && !strings.Contains(logs.String(), "TA0002/T1059/T1059.004")) {
				t.Fatalf("removal in code logged = %v, want %v\n%s", logged, tc.removed, logs.String())
			}
		})
	}
}

// A repair is asked to fix every finding of a check at once, and it can fix
// the text and leave a flagged mapping in place. The ways handling that could
// go wrong: the brief is quarantined although deleting the entry is all that
// is left to do, the entry is deleted and the repaired text goes out without
// its recheck, a claim the repair kept outside ttps is forgiven along with
// the mapping, or an entry is deleted although the finding singles none out.
// The finding was made on the checked brief: a sentence two of its entries
// shared names neither, also once the repair has dropped one of the two.
func TestTechniqueMappingKeptByRepairIsRemovedInCode(t *testing.T) {
	initialAccess := ttpEntryYAML("TA0001", "T1190", "", ttpRemoteEvidence)
	unixShell := ttpEntryYAML("TA0002", "T1059", "T1059.004", ttpShellEvidence)
	const checkedContent, repairedContent = "content: Review Windows process creation telemetry for the binary path described by the source.", "content: Review process creation for the binary path described by the source."
	shell := groundingIssue{Kind: groundingKindUnsupported, Field: "ttps", BriefQuote: ttpShellEvidence, Reason: "The source describes PHP code execution, not a Unix shell."}
	telemetry := groundingIssue{Kind: groundingKindUnsupported, Field: "content", BriefQuote: "Review Windows process creation telemetry", Reason: "The source names no telemetry."}
	repairedRound, paidRound := []string{"grounding", "grounding_repair"}, []string{"grounding", "grounding_repair", "grounding_recheck"}
	sharedSentence := ttpEntryYAML("TA0001", "T1190", "", ttpShellEvidence)
	for _, tc := range []struct {
		name        string
		entries     []string // of the checked brief
		repaired    []string // of the brief the scripted repair returns
		repairText  bool     // the scripted repair rewrites the flagged content sentence
		stages      []string
		quarantined bool
		mappings    []string
	}{
		{"repair fixed the text and kept the mapping", []string{initialAccess, unixShell}, []string{initialAccess, unixShell}, true, paidRound, false, []string{"TA0001/T1190/"}},
		{"repair kept the mapping and the flagged text", []string{initialAccess, unixShell}, []string{initialAccess, unixShell}, false, repairedRound, true, nil},
		{"kept evidence sentence names two mappings", []string{sharedSentence, unixShell}, []string{sharedSentence, unixShell}, true, repairedRound, true, nil},
		{"repair dropped one of two mappings that shared the sentence", []string{sharedSentence, unixShell}, []string{sharedSentence}, true, repairedRound, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			original, repair := ttpBrief(tc.entries...), ttpBrief(tc.repaired...)
			if tc.repairText {
				repair = strings.Replace(repair, checkedContent, repairedContent, 1)
			}
			client := &contractStageLLM{t: t, repair: repair, reports: []groundingReport{{Issues: []groundingIssue{shell, telemetry}}}}
			var logs bytes.Buffer
			p := New(Config{DB: db, LLMClient: client, Logger: slog.New(slog.NewTextHandler(&logs, nil)), MaxGroundingAttempts: 1})
			item := scraper.RawItem{SourceID: "ttp-kept:" + tc.name, Source: "research", URL: "https://vendor.example/advisory", Title: "Windows path detection", Content: strings.Repeat(ttpRemoteEvidence+" "+ttpShellEvidence+" ", 6), Enriched: true}
			state := processingCandidate{Item: item, BriefYAML: original, Score: 5, Confidence: 1, AttemptID: "attempt-1"}
			if err := p.processCandidate(context.Background(), p.processingInputKey(item), state); err != nil {
				t.Fatal(err)
			}
			if strings.Join(client.stages, ",") != strings.Join(tc.stages, ",") {
				t.Fatalf("paid model stages = %v, want %v\n%s", client.stages, tc.stages, logs.String())
			}
			if reason, quarantined, err := db.PipelineQuarantineReason(item.SourceID); err != nil || quarantined != tc.quarantined {
				t.Fatalf("quarantined = %v (%q, %v), want %v\n%s", quarantined, reason, err, tc.quarantined, logs.String())
			}
			var drafts [][]string
			for draft, err := range db.DraftsWithStatus(storage.StatusPending) {
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(draft.BriefYAML, repairedContent) {
					t.Fatalf("draft does not carry the repaired text: %s", draft.BriefYAML)
				}
				drafts = append(drafts, briefMappings(t, draft.BriefYAML))
			}
			want := [][]string{tc.mappings}
			if tc.quarantined {
				want = nil
			}
			if !reflect.DeepEqual(drafts, want) {
				t.Fatalf("draft mappings = %v, want %v\n%s", drafts, want, logs.String())
			}
			if logged := strings.Contains(logs.String(), "removed unsupported technique mappings in code"); logged == tc.quarantined {
				t.Fatalf("removal in code logged = %v, quarantined = %v\n%s", logged, tc.quarantined, logs.String())
			}
		})
	}
}

// A pure denial-of-service brief carries the pipeline's severity cap as a
// witness bound to the exact brief text. Removing a mapping changes that text
// and none of the cap's inputs, so the decision must follow the trimmed brief:
// a later check would otherwise read the capped label as the model's own.
func TestTechniqueMappingRemovalKeepsSeverityPolicyDecision(t *testing.T) {
	p := &Pipeline{}
	item := scraper.RawItem{SourceID: "test:1", Source: "sploitus", Title: "Example", Content: "CVSS 8.7 High"}
	state := processingCandidate{Item: item, PolicyKey: p.processingPolicyKey(), EvidenceKey: p.processingKey(item)}
	validated, _, capped, err := NewBriefValidator().validateWithDoSCap(dosWitnessDraft + "ttps:\n" + ttpEntryYAML("TA0040", "T1499", "", "Crafted network input causes a denial of service."))
	if err != nil || !capped {
		t.Fatalf("cap=%v err=%v", capped, err)
	}
	state.BriefYAML = p.normalizeSeverity(validated, item, nil)
	p.recordDoSSeverityWitness(&state, capped, nil, false)
	if !p.validDoSSeverityWitness(state) {
		t.Fatal("fixture must hold a valid severity policy decision")
	}
	mappings, ok := p.settleUnsupportedTTPs(&state, ttpResult(ttpFinding("ttps", "T1499")))
	if !ok || !reflect.DeepEqual(mappings, []string{"TA0040/T1499/"}) || strings.Contains(state.BriefYAML, "T1499") {
		t.Fatalf("mapping not removed: %v (%v)\n%s", mappings, ok, state.BriefYAML)
	}
	if !p.validDoSSeverityWitness(state) {
		t.Fatal("removing a technique mapping dropped the severity policy decision")
	}
}
