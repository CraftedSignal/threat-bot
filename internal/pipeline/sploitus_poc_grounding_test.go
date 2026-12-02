package pipeline

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

func sploitusPoCItem() scraper.RawItem {
	const cve = "CVE-2024-38355"
	const url = "https://sploitus.com/exploit?id=example"
	return scraper.RawItem{SourceID: "sploitus:example", Source: "sploitus", Title: cve + "-PoC", URL: url, Content: fmt.Sprintf("A public exploit or PoC has been published on Sploitus for **%s**.\n\n- CVE: %s\n- Source: %s\n\nThe availability of a working exploit significantly elevates the risk for unpatched systems.", cve, cve, url)}
}

func TestPreviouslyAcceptedSploitusCheckpointIsCheckedAgain(t *testing.T) {
	const legacyPolicy = "c05ecfd7846d565f717a408964254640d915bda165e3c575854198b1845e11b3"
	db := mustOpenTestDB(t)
	defer db.Close()
	item := sploitusPoCItem()
	item.Enriched = true
	checks := 0
	stop := errors.New("test grounding outage")
	client := referenceTestLLM{respond: func(ctx context.Context, prompt, _ string, _ *llm.Schema, _ any) error {
		if llm.CallMetadataFromContext(ctx).Stage != "grounding" {
			t.Fatalf("previous checkpoint bought unexpected %q work", llm.CallMetadataFromContext(ctx).Stage)
		}
		checks++
		if strings.Contains(prompt, sploitusSyntheticWorkability) || !strings.Contains(prompt, "has_poc: true") {
			t.Fatal("resumed candidate did not receive new checker view")
		}
		return stop
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	if p.processingPolicyKey() != legacyPolicy {
		t.Fatal("existing policy identity changed")
	}
	brief := strings.Replace(validWindowsPathBriefYAML, "title: Windows Path Detection", "title: CVE-2024-38355 Windows Path Detection", 1) + "\naffected_products: [Example]\nhas_poc: true\n"
	state := processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1, PolicyKey: legacyPolicy, EvidenceKey: p.processingKey(item), GroundingFindingPolicy: groundingFindingPolicyVersion}
	payload, err := yaml.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PutProcessingCheckpoint(storage.ProcessingCheckpoint{SourceID: item.SourceID, InputKey: p.processingInputKey(item), Payload: string(payload), RetryAt: time.Time{}}); err != nil {
		t.Fatal(err)
	}
	err = p.processItem(context.Background(), item)
	if !errors.Is(err, stop) || checks != 1 {
		t.Fatalf("saved candidate bypassed new grounding: checks=%d err=%v", checks, err)
	}
	if seen, err := db.HasSeen(item.SourceID); err != nil || seen {
		t.Fatalf("candidate published despite unavailable grounding: seen=%v err=%v", seen, err)
	}
}

const sploitusPoCBrief = "title: CVE-2024-38355\nsummary: CVE-2024-38355 notice\ncontent: CVE-2024-38355 notice\nhas_poc: true\n"

func TestSploitusPoCViewRequiresExactScopedSourceAndPipelineFlag(t *testing.T) {
	item := sploitusPoCItem()
	for _, tc := range []struct {
		name  string
		item  scraper.RawItem
		brief string
		want  bool
	}{
		{"exact listing", item, sploitusPoCBrief, true},
		{"enriched listing", func() scraper.RawItem {
			x := item
			x.Content += "\n\n---\n\nAn advisory discusses the vulnerability."
			return x
		}(), sploitusPoCBrief, true},
		{"contradictory enrichment remains visible", func() scraper.RawItem { x := item; x.Content += "\n\n---\n\nNo public exploit is available."; return x }(), sploitusPoCBrief, true},
		{"no flag", item, strings.Replace(sploitusPoCBrief, "has_poc: true", "has_poc: false", 1), false},
		{"different brief CVE", item, strings.ReplaceAll(sploitusPoCBrief, "2024-38355", "2024-38356"), false},
		{"multiple brief CVEs", item, sploitusPoCBrief + "cves:\n  - id: CVE-2024-38356\n", false},
		{"nested other CVE", item, sploitusPoCBrief + "action_plan:\n  note: CVE-2024-38356\n", false},
		{"source not tracker", func() scraper.RawItem { x := item; x.Source = "rss"; return x }(), sploitusPoCBrief, false},
		{"contradictory content", func() scraper.RawItem { x := item; x.Content += " No public exploit is available."; return x }(), sploitusPoCBrief, false},
		{"missing listing", func() scraper.RawItem { x := item; x.Content = "No exploit is available."; return x }(), sploitusPoCBrief, false},
		{"different source title", func() scraper.RawItem { x := item; x.Title = "CVE-2024-38356-PoC"; return x }(), sploitusPoCBrief, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := groundingViewForItem(tc.brief, tc.item)
			if got := strings.Contains(view, "has_poc: true"); got != tc.want {
				t.Fatalf("has_poc visible=%v, want=%v; %s", got, tc.want, view)
			}
		})
	}
}

func TestSploitusGroundingEvidenceDoesNotInventWorkingExploit(t *testing.T) {
	item := sploitusPoCItem()
	revision := item.ContentRevision()
	cleaned := sploitusGroundingItem(item)
	if strings.Contains(cleaned.Content, "working exploit") || !strings.Contains(cleaned.Content, "unverified") || !strings.Contains(cleaned.Content, "public exploit or PoC") {
		t.Fatalf("grounding evidence did not preserve the source report with uncertainty: %s", cleaned.Content)
	}
	if item.ContentRevision() != revision || !strings.Contains(item.Content, "working exploit") {
		t.Fatal("original item/revision was mutated")
	}
	other := item
	other.Content += "\n\n---\n\nThe vendor independently verified a working exploit."
	if got := sploitusGroundingItem(other); !strings.Contains(got.Content, "The vendor independently verified a working exploit.") || strings.Contains(got.Content, "working exploit significantly elevates") {
		t.Fatal("enrichment lost or synthesized workability survived")
	}
	other.Content += " changed source"
	other.Title = "a different title"
	if got := sploitusGroundingItem(other); got.Content != other.Content {
		t.Fatal("unrecognized content must not be rewritten")
	}
}

func TestSploitusPoCPipelineStillHoldsOtherUnsupportedClaims(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := sploitusPoCItem()
	brief := strings.Replace(validWindowsPathBriefYAML, "title: Windows Path Detection", "title: CVE-2024-38355 Windows Path Detection", 1) + "\naffected_products: [Example]\n"
	checks, repairs := 0, 0
	repairStop := errors.New("test repair outage")
	client := referenceTestLLM{respond: func(ctx context.Context, prompt, _ string, _ *llm.Schema, out any) error {
		if strings.Contains(prompt, "working exploit significantly elevates") {
			t.Fatal("fabricated workability appeared as source evidence")
		}
		switch llm.CallMetadataFromContext(ctx).Stage {
		case "grounding":
			checks++
			if !strings.Contains(prompt, "has_poc: true") || !strings.Contains(prompt, "workability") {
				t.Fatal("checker did not see scoped PoC flag and source limitation")
			}
			return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"summary","brief_quote":"Detects a Windows binary path.","reason":"The source describes no Windows process detection."}]}`, out)
		case "grounding_repair":
			repairs++
			return repairStop
		default:
			t.Fatalf("unexpected stage %q", llm.CallMetadataFromContext(ctx).Stage)
			return nil
		}
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	state := processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1}
	err := p.processCandidate(context.Background(), p.processingInputKey(item), state)
	if !errors.Is(err, repairStop) || checks != 1 || repairs != 1 {
		t.Fatalf("other unsupported claim bypassed: checks=%d repairs=%d err=%v", checks, repairs, err)
	}
	if seen, err := db.HasSeen(item.SourceID); err != nil || seen {
		t.Fatalf("unsupported candidate marked seen: %v %v", seen, err)
	}
}

func TestSploitusPoCFlagIsVisibleAfterRepair(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := sploitusPoCItem()
	brief := strings.Replace(validWindowsPathBriefYAML, "title: Windows Path Detection", "title: CVE-2024-38355 Windows Path Detection", 1) + "\naffected_products: [Example]\n"
	revised := strings.Replace(brief, "Detects a Windows binary path.", "The listing reports CVE-2024-38355.", 1)
	recheckStop := errors.New("test recheck outage")
	stages := []string{}
	client := referenceTestLLM{respond: func(ctx context.Context, prompt, _ string, _ *llm.Schema, out any) error {
		stage := llm.CallMetadataFromContext(ctx).Stage
		stages = append(stages, stage)
		if strings.Contains(prompt, sploitusSyntheticWorkability) {
			t.Fatalf("stage %s received invented workability", stage)
		}
		switch stage {
		case "grounding":
			return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"summary","brief_quote":"Detects a Windows binary path.","reason":"The source describes no Windows process detection."}]}`, out)
		case "grounding_repair":
			return structuredFromText(revised, out)
		case "grounding_recheck":
			if !strings.Contains(prompt, "has_poc: true") || !strings.Contains(prompt, "workability") {
				t.Fatal("recheck lost the pipeline PoC flag or source limitation")
			}
			return recheckStop
		default:
			t.Fatalf("unexpected stage %q", stage)
			return nil
		}
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	state := processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1}
	err := p.processCandidate(context.Background(), p.processingInputKey(item), state)
	if !errors.Is(err, recheckStop) || strings.Join(stages, ",") != "grounding,grounding_repair,grounding_recheck" {
		t.Fatalf("unexpected repair path: stages=%v err=%v", stages, err)
	}
}

func TestConflictingSploitusPoCClaimIsCheckedAndHeld(t *testing.T) {
	for _, denial := range []string{"No public exploit is available.", "No public proof of concept is available."} {
		t.Run(denial, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			item := sploitusPoCItem()
			item.Content += "\n\n---\n\n" + denial
			brief := strings.Replace(validWindowsPathBriefYAML, "title: Windows Path Detection", "title: CVE-2024-38355 Windows Path Detection", 1) + "\naffected_products: [Example]\n"
			stop := errors.New("test repair outage")
			checks := 0
			client := referenceTestLLM{respond: func(ctx context.Context, prompt, _ string, _ *llm.Schema, out any) error {
				switch llm.CallMetadataFromContext(ctx).Stage {
				case "grounding":
					checks++
					if !strings.Contains(prompt, "has_poc: true") || !strings.Contains(prompt, denial) {
						t.Fatal("checker did not receive published flag and contradictory evidence")
					}
					return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"has_poc","brief_quote":"has_poc: true","reason":"The source contains conflicting PoC availability evidence."}]}`, out)
				case "grounding_repair":
					return stop
				default:
					t.Fatal("unexpected call")
					return nil
				}
			}}
			p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
			err := p.processCandidate(context.Background(), p.processingInputKey(item), processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1})
			if !errors.Is(err, stop) || checks != 1 {
				t.Fatalf("contradiction bypassed checker: checks=%d err=%v", checks, err)
			}
			if seen, err := db.HasSeen(item.SourceID); err != nil || seen {
				t.Fatalf("conflicted candidate marked seen: %v %v", seen, err)
			}
		})
	}
}

func TestStaleSploitusPoCOmissionRechecksWithoutRepeatedRepair(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := sploitusPoCItem()
	item.Enriched = true
	brief := strings.Replace(validWindowsPathBriefYAML, "title: Windows Path Detection", "title: CVE-2024-38355 Windows Path Detection", 1) + "\naffected_products: [Example]\nhas_poc: true\n"
	issue := "exploitation_evidence: missing source-supported fact for CVE-2024-38355: The brief fails to document that a public proof-of-concept (PoC) exploit exists for this vulnerability, which is substantiated by multiple sections of the provided source evidence. (source: A public exploit or PoC has been published on Sploitus for **CVE-2024-38355**.)"
	history, _ := trackGroundingIssueCycle(nil, []string{issue})
	checks := 0
	stop := errors.New("test grounding outage")
	client := referenceTestLLM{respond: func(ctx context.Context, prompt, _ string, _ *llm.Schema, _ any) error {
		if llm.CallMetadataFromContext(ctx).Stage != "grounding" {
			t.Fatalf("stale PoC finding caused %q instead of checking", llm.CallMetadataFromContext(ctx).Stage)
		}
		checks++
		if !strings.Contains(prompt, "has_poc: true") || strings.Contains(prompt, sploitusSyntheticWorkability) {
			t.Fatal("new grounding inputs missing")
		}
		return stop
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 3})
	if _, err := db.RecordGroundingAttempt(item.SourceID); err != nil {
		t.Fatal(err)
	}
	state := processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1, Issues: []string{issue}, GroundingFindingPolicy: groundingFindingPolicyVersion, GroundingIssueHistory: history, GroundingRecheckFailed: true, GroundingAttemptCount: 1}
	if err := p.saveCandidate(p.processingInputKey(item), state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	err := p.processItem(context.Background(), item)
	if !errors.Is(err, stop) || checks != 1 {
		t.Fatalf("stale omission retried or quarantined: checks=%d err=%v", checks, err)
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("checkpoint missing: %v", err)
	}
	var saved processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.GroundingAttemptCount != 2 || len(saved.GroundingIssueHistory) != 1 {
		t.Fatalf("attempt budget/history reset: %+v", saved)
	}
}

func TestStalePoCMigrationKeepsOtherFindingsAndBudgets(t *testing.T) {
	item := sploitusPoCItem()
	issue := "exploitation_evidence: missing source-supported fact for CVE-2024-38355: The brief fails to document that a public proof-of-concept (PoC) exploit exists for this vulnerability, which is substantiated by multiple sections of the provided source evidence. (source: A public exploit or PoC has been published on Sploitus for **CVE-2024-38355**.)"
	other := "summary: source does not establish workability"
	state := processingCandidate{Item: item, BriefYAML: sploitusPoCBrief, Issues: []string{issue, other}, GroundingIssueHistory: []string{"existing-history"}, GroundingRecheckFailed: true, GroundingAttemptCount: 2}
	if !removeStaleSploitusPoCOmission(&state) || len(state.Issues) != 1 || state.Issues[0] != other || !state.GroundingRecheckFailed || state.GroundingAttemptCount != 2 || len(state.GroundingIssueHistory) != 1 {
		t.Fatalf("unrelated finding or retry state changed: %+v", state)
	}
	state.Issues = []string{strings.Replace(issue, "multiple sections", "other sections", 1)}
	if removeStaleSploitusPoCOmission(&state) || len(state.Issues) != 1 {
		t.Fatal("non-exact finding must remain a blocker")
	}
}

func TestStalePoCAtAttemptLimitRemainsHeldWithoutAnotherCall(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := sploitusPoCItem()
	item.Enriched = true
	brief := strings.Replace(validWindowsPathBriefYAML, "title: Windows Path Detection", "title: CVE-2024-38355 Windows Path Detection", 1) + "\naffected_products: [Example]\nhas_poc: true\n"
	issue := "exploitation_evidence: missing source-supported fact for CVE-2024-38355: The brief fails to document that a public proof-of-concept (PoC) exploit exists for this vulnerability, which is substantiated by multiple sections of the provided source evidence. (source: A public exploit or PoC has been published on Sploitus for **CVE-2024-38355**.)"
	history, _ := trackGroundingIssueCycle(nil, []string{issue})
	calls := 0
	client := referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error {
		calls++
		return errors.New("unexpected provider call")
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 2})
	for range 2 {
		if _, err := db.RecordGroundingAttempt(item.SourceID); err != nil {
			t.Fatal(err)
		}
	}
	state := processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1, Issues: []string{issue}, GroundingFindingPolicy: groundingFindingPolicyVersion, GroundingIssueHistory: history, GroundingRecheckFailed: true, GroundingAttemptCount: 2}
	if err := p.saveCandidate(p.processingInputKey(item), state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		err := p.processItem(context.Background(), item)
		var held durableGroundingHoldError
		if err != nil && !errors.As(err, &held) {
			t.Fatalf("at-limit candidate not held: %v", err)
		}
	}
	if seen, err := db.HasSeen(item.SourceID); err != nil || seen || calls != 0 {
		t.Fatalf("at-limit candidate lost or called provider: seen=%v calls=%d err=%v", seen, calls, err)
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("hold lost checkpoint: %v", err)
	}
	var saved processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &saved); err != nil || saved.GroundingFailure == nil || saved.GroundingAttemptCount != 2 || len(saved.GroundingIssueHistory) != 1 {
		t.Fatalf("hold lost accounting: %+v err=%v", saved, err)
	}
	if attempts, err := db.RecordGroundingAttempt(item.SourceID); err != nil || attempts != 3 {
		t.Fatalf("hold changed durable attempt count: attempts=%d err=%v", attempts, err)
	}
}

func TestStalePoCLastAvailableCheckOutageHolds(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := sploitusPoCItem()
	item.Enriched = true
	brief := strings.Replace(validWindowsPathBriefYAML, "title: Windows Path Detection", "title: CVE-2024-38355 Windows Path Detection", 1) + "\naffected_products: [Example]\nhas_poc: true\n"
	issue := "exploitation_evidence: missing source-supported fact for CVE-2024-38355: The brief fails to document that a public proof-of-concept (PoC) exploit exists for this vulnerability, which is substantiated by multiple sections of the provided source evidence. (source: A public exploit or PoC has been published on Sploitus for **CVE-2024-38355**.)"
	history, _ := trackGroundingIssueCycle(nil, []string{issue})
	calls := 0
	client := referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error {
		calls++
		return errors.New("test grounding outage")
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 2})
	if _, err := db.RecordGroundingAttempt(item.SourceID); err != nil {
		t.Fatal(err)
	}
	state := processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1, Issues: []string{issue}, GroundingFindingPolicy: groundingFindingPolicyVersion, GroundingIssueHistory: history, GroundingRecheckFailed: true, GroundingAttemptCount: 1}
	if err := p.saveCandidate(p.processingInputKey(item), state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	var held durableGroundingHoldError
	if err := p.processItem(context.Background(), item); !errors.As(err, &held) {
		t.Fatalf("last check outage did not hold: %v", err)
	}
	if err := p.processItem(context.Background(), item); err != nil && !errors.As(err, &held) {
		t.Fatalf("held candidate retried: %v", err)
	}
	if seen, err := db.HasSeen(item.SourceID); err != nil || seen || calls != 1 {
		t.Fatalf("outage lost candidate or repeated check: seen=%v calls=%d err=%v", seen, calls, err)
	}
}

func TestStalePoCRecheckSurvivesRestartAndMultipleOutages(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := sploitusPoCItem()
	item.Enriched = true
	brief := strings.Replace(validWindowsPathBriefYAML, "title: Windows Path Detection", "title: CVE-2024-38355 Windows Path Detection", 1) + "\naffected_products: [Example]\nhas_poc: true\n"
	issue := "exploitation_evidence: missing source-supported fact for CVE-2024-38355: The brief fails to document that a public proof-of-concept (PoC) exploit exists for this vulnerability, which is substantiated by multiple sections of the provided source evidence. (source: A public exploit or PoC has been published on Sploitus for **CVE-2024-38355**.)"
	history, _ := trackGroundingIssueCycle(nil, []string{issue})
	calls := 0
	client := referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error {
		calls++
		return errors.New("test grounding outage")
	}}
	cfg := Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 3, RetryBackoff: -time.Second}
	p := New(cfg)
	if _, err := db.RecordGroundingAttempt(item.SourceID); err != nil {
		t.Fatal(err)
	}
	state := processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1, Issues: []string{issue}, GroundingFindingPolicy: groundingFindingPolicyVersion, GroundingIssueHistory: history, GroundingRecheckFailed: true, GroundingAttemptCount: 1}
	if err := p.saveCandidate(p.processingInputKey(item), state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := p.processItem(context.Background(), item); err == nil {
		t.Fatal("first outage must retain candidate")
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil || !strings.Contains(cp.Payload, "sploituspocrecheckpending: true") {
		t.Fatalf("recheck marker not persisted with candidate: checkpoint=%+v err=%v", cp, err)
	}
	var held durableGroundingHoldError
	if err := New(cfg).processItem(context.Background(), item); !errors.As(err, &held) {
		t.Fatalf("restarted final outage did not hold: %v", err)
	}
	if err := New(cfg).processItem(context.Background(), item); err != nil && !errors.As(err, &held) {
		t.Fatalf("held restart bought work: %v", err)
	}
	if seen, err := db.HasSeen(item.SourceID); err != nil || seen || calls != 2 {
		t.Fatalf("restart lost candidate or repeated work: seen=%v calls=%d err=%v", seen, calls, err)
	}
}

func TestStalePoCCrashAfterAttemptReservationDoesNotOvercount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	item := sploitusPoCItem()
	item.Enriched = true
	brief := strings.Replace(validWindowsPathBriefYAML, "title: Windows Path Detection", "title: CVE-2024-38355 Windows Path Detection", 1) + "\naffected_products: [Example]\nhas_poc: true\n"
	calls := 0
	client := referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error {
		calls++
		return errors.New("unexpected provider call")
	}}
	cfg := Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 2}
	p := New(cfg)
	state := processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1, GroundingFindingPolicy: groundingFindingPolicyVersion, GroundingIssueHistory: []string{"prior-finding"}, GroundingAttemptCount: 1, SploitusPoCRecheckPending: true}
	if err := p.saveCandidate(p.processingInputKey(item), state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	// Simulate a process crash after reserving the last attempt but before
	// updating its checkpoint; reopen the database to recover durable state.
	for range 2 {
		if _, err := db.RecordGroundingAttempt(item.SourceID); err != nil {
			t.Fatal(err)
		}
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
	var held durableGroundingHoldError
	if err := New(cfg).processItem(context.Background(), item); !errors.As(err, &held) {
		t.Fatalf("exhausted durable reservation did not hold: %v", err)
	}
	if seen, err := db.HasSeen(item.SourceID); err != nil || seen || calls != 0 {
		t.Fatalf("candidate lost or provider called: seen=%v calls=%d err=%v", seen, calls, err)
	}
	if attempts, err := db.RecordGroundingAttempt(item.SourceID); err != nil || attempts != 3 {
		t.Fatalf("reservation at limit overcounted: attempts=%d err=%v", attempts, err)
	}
}
