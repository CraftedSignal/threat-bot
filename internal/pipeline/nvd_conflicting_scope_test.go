package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"gopkg.in/yaml.v3"
)

const identityIQSource85253 = "This vulnerability impacts all versions of IdentityIQ and allows an unauthenticated attacker to access protected application resources and pages."
const identityIQAffected85253 = `{"cve_id":"CVE-2026-85253","product":"IdentityIQ","kind":"affected","text":"{\"vendor\":\"SailPoint\",\"product\":\"IdentityIQ\",\"defaultStatus\":\"unaffected\",\"versions\":[{\"status\":\"affected\",\"version\":\"8.5\",\"lessThanOrEqual\":\"8.5p2\",\"versionType\":\"custom\"},{\"status\":\"affected\",\"version\":\"8.4\",\"lessThanOrEqual\":\"8.4p4\",\"versionType\":\"custom\"},{\"status\":\"affected\",\"version\":\"8.3\",\"lessThanOrEqual\":\"8.3p5\",\"versionType\":\"custom\"},{\"status\":\"affected\",\"version\":\"8.2\",\"lessThanOrEqual\":\"8.2p7\",\"versionType\":\"custom\"}]}"}`

func TestNVDAssemblyHighlightsContradictoryVersionScope(t *testing.T) {
	const valid = `{"id":"example","slug":"example","title":"IdentityIQ advisory","summary":"Review IdentityIQ applicability.","severity":"medium","content":"Review the vendor advisory."}`
	client := &briefScriptedLLM{replies: []briefLLMReply{{text: valid}}}
	item := scraper.RawItem{Source: "nvd", SourceID: "nvd:CVE-2026-85253", Title: "CVE-2026-85253", Content: identityIQSource85253}
	_, err := NewBriefAssembler(client).assemble(context.Background(), item, nil, briefWriting{Evidence: identityIQAffected85253})
	if err != nil {
		t.Fatal(err)
	}
	if len(client.systems) != 1 || !strings.Contains(client.systems[0], "CONTRADICTORY VERSION SCOPE") {
		t.Fatal("no explicit conflict instruction at assembly boundary")
	}
	for _, fact := range []string{"all versions of IdentityIQ", "8.5p2", "8.4p4", "8.3p5", "8.2p7", "unaffected"} {
		if !strings.Contains(client.prompts[0], fact) {
			t.Fatalf("assembly lost primary fact %q", fact)
		}
	}
}

func TestNVDAssemblyUsesPreviousPromptCacheWithoutProviderCall(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	const valid = `{"id":"example","slug":"example","title":"IdentityIQ advisory","summary":"Review IdentityIQ applicability.","severity":"medium","content":"This vulnerability impacts all versions of IdentityIQ.","affected_products":["IdentityIQ"]}`
	live := &briefScriptedLLM{replies: []briefLLMReply{{text: valid}, {text: valid}}}
	item := scraper.RawItem{Source: "nvd", SourceID: "nvd:CVE-2026-85253", Title: "CVE-2026-85253", Content: identityIQSource85253}
	ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{Stage: "assembly"})
	if _, err := NewBriefAssembler(live).assemble(ctx, item, nil, briefWriting{Evidence: identityIQAffected85253}); err != nil {
		t.Fatal(err)
	}
	cached := llm.NewCachedClient(live, "scope-cache", db, quietLogger())
	var seed generatedBrief
	if err := cached.GenerateStructured(ctx, live.prompts[0], compactAdvisorySystemPrompt+nvdAssemblyPrivilegeGuidance, briefResponseSchema, &seed); err != nil {
		t.Fatal(err)
	}
	before := len(live.prompts)
	brief, err := NewBriefAssembler(cached).assemble(ctx, item, nil, briefWriting{Evidence: identityIQAffected85253})
	if err != nil {
		t.Fatal(err)
	}
	if len(live.prompts) != before {
		t.Fatalf("previous prompt cache missed: calls %d -> %d", before, len(live.prompts))
	}
	checks := 0
	checker := NewGroundingChecker(referenceTestLLM{respond: func(_ context.Context, prompt, _ string, _ *llm.Schema, out any) error {
		checks++
		if !strings.Contains(prompt, "all versions of IdentityIQ") || !strings.Contains(prompt, "8.5p2") {
			t.Fatal("checker did not receive both the claim and structured scope")
		}
		return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"content","brief_quote":"all versions of IdentityIQ","reason":"The record has conflicting version scope."}]}`, out)
	}})
	result, err := checker.Check(context.Background(), item.Title, identityIQAffected85253+"\n"+item.Content, brief)
	if err != nil || checks != 1 || result.Grounded {
		t.Fatalf("cached previous assembly bypassed grounding: checks=%d result=%+v err=%v", checks, result, err)
	}
}

func TestConflictingVersionScopeRepairKeepsBothSourceStatements(t *testing.T) {
	attempts := 0
	checker := NewGroundingChecker(referenceTestLLM{respond: func(_ context.Context, prompt, _ string, _ *llm.Schema, _ any) error {
		attempts++
		for _, want := range []string{"CONTRADICTORY VERSION SCOPE", "all versions of IdentityIQ", "8.5p2", "grounding issue"} {
			if !strings.Contains(prompt, want) {
				t.Errorf("repair request missing %q", want)
			}
		}
		return errors.New("test provider unavailable")
	}})
	_, err := checker.repair(context.Background(), "CVE-2026-85253", identityIQAffected85253+"\n"+identityIQSource85253, "content: all versions of IdentityIQ", []string{"grounding issue"}, repairGuidance(scraper.RawItem{Source: "nvd"}))
	if err == nil || attempts != 1 {
		t.Fatalf("unexpected repair result: calls=%d err=%v", attempts, err)
	}
}

func TestOtherSourceRepairKeepsOriginalPrompt(t *testing.T) {
	calls := 0
	checker := NewGroundingChecker(referenceTestLLM{respond: func(_ context.Context, prompt, _ string, _ *llm.Schema, _ any) error {
		calls++
		if strings.Contains(prompt, "NVD CONTRADICTORY VERSION SCOPE") {
			t.Fatal("NVD repair guidance reached another source")
		}
		return errors.New("test provider unavailable")
	}})
	if _, err := checker.Repair(context.Background(), "other", "source", "content: example", []string{"issue"}); err == nil || calls != 1 {
		t.Fatalf("unexpected repair: calls=%d err=%v", calls, err)
	}
}

func TestRetainedNVDVersionFindingUsesScopedRepairWithoutReassembly(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := scraper.RawItem{Source: "nvd", SourceID: "nvd:CVE-2026-85253", Title: "IdentityIQ CVE-2026-85253", Content: identityIQSource85253, Enriched: true}
	item.Revision = item.ContentRevision()
	var fact cnaSourceFact
	if err := json.Unmarshal([]byte(identityIQAffected85253), &fact); err != nil {
		t.Fatal(err)
	}
	repairErr := errors.New("repair unavailable")
	calls := 0
	client := referenceTestLLM{respond: func(ctx context.Context, prompt, _ string, _ *llm.Schema, _ any) error {
		calls++
		if llm.CallMetadataFromContext(ctx).Stage != "grounding_repair" {
			t.Fatalf("unexpected provider stage %q", llm.CallMetadataFromContext(ctx).Stage)
		}
		for _, want := range []string{"CONTRADICTORY VERSION SCOPE", "all versions of IdentityIQ", "8.5p2", "content: conflicting version scope"} {
			if !strings.Contains(prompt, want) {
				t.Errorf("retained candidate repair missing %q", want)
			}
		}
		return repairErr
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 3, RetryBackoff: -time.Second})
	p.cveVerifier.cache["CVE-2026-85253"] = &CVEMeta{Exists: true, Verification: CVEVerification{Status: "verified", Source: "cve_program"}, CachedAt: time.Now(), CNAChecked: true, CNAFacts: []cnaSourceFact{fact}}
	brief := strings.Replace(validWindowsPathBriefYAML, "title: Windows Path Detection", "title: IdentityIQ CVE-2026-85253", 1) + "\naffected_products: [IdentityIQ]\naction_plan:\n  immediate_actions:\n    - action: Upgrade to the fixed release.\n      evidence: The record names one.\n"
	state := processingCandidate{Item: item, Extraction: &ExtractionResult{}, BriefYAML: brief, Score: 5, Confidence: 1, Issues: []string{"content: conflicting version scope"}, GroundingFindingPolicy: groundingFindingPolicyVersion, GroundingAttemptCount: 1}
	if _, err := db.RecordGroundingAttempt(item.SourceID); err != nil {
		t.Fatal(err)
	}
	if err := p.saveCandidate(p.processingInputKey(item), state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := p.processItem(context.Background(), item); !errors.Is(err, repairErr) {
		t.Fatalf("retained checkpoint did not reach repair: %v", err)
	}
	if calls != 1 {
		t.Fatalf("unexpected calls: %d", calls)
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("missing checkpoint after outage: %v", err)
	}
	var saved processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.GroundingAttemptCount != 2 || len(saved.Issues) != 1 {
		t.Fatalf("attempt or finding lost: %+v", saved)
	}
	if seen, err := db.HasSeen(item.SourceID); err != nil || seen {
		t.Fatalf("candidate consumed: seen=%v err=%v", seen, err)
	}
}
