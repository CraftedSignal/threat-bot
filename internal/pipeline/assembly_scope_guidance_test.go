package pipeline

import (
	"context"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
)

const scopeGuidanceTestBrief = `{"id":"example","slug":"example","title":"Vendor notice","summary":"Vendor notice.","severity":"medium","content":"Confirmed notice."}`

func TestAssemblyKeepsPartialMitigationAndSeparateCVEsScoped(t *testing.T) {
	item := scraper.RawItem{
		Source: "vendor",
		Title:  "Vendor security advisory",
		Content: "CVE-2099-1001 affects the first handler. CVE-2099-1002 affects the second handler. " +
			"Version 10.1 is a partial mitigation; it does not change the underlying authorization logic.",
	}
	client := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	if _, err := NewBriefAssembler(client).Assemble(context.Background(), item, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, guidance := range []string{"Treat a partial mitigation as partial", "Do not transfer a claim between CVEs", "when its context unambiguously resolves it"} {
		if !strings.Contains(client.systems[0], guidance) {
			t.Errorf("assembly did not receive guidance %q", guidance)
		}
	}
	if !strings.Contains(client.prompts[0], item.Content) {
		t.Fatal("assembly lost the source evidence")
	}
}

func TestAssemblyReusesPreviousExactRequestAfterScopeGuidance(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := scraper.RawItem{Source: "vendor", Title: "Vendor advisory", Content: "CVE-2099-1001 and CVE-2099-1002 have different impacts."}
	ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{Stage: "assembly"})
	probe := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	if _, err := NewBriefAssembler(probe).Assemble(ctx, item, nil, nil); err != nil {
		t.Fatal(err)
	}
	live := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	cached := llm.NewCachedClient(live, "test-model", db, quietLogger())
	var seed generatedBrief
	if err := cached.GenerateStructured(ctx, probe.prompts[0], assemblySystemPrompt(item), briefResponseSchema, &seed); err != nil {
		t.Fatal(err)
	}
	if _, err := NewBriefAssembler(cached).Assemble(ctx, item, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(live.prompts) != 1 {
		t.Fatalf("cached previous assembly caused %d provider calls, want 1 seed call", len(live.prompts))
	}
}

func TestScopeGuidanceDoesNotBuyNewAssemblyAfterCacheReadError(t *testing.T) {
	for _, failAt := range []int{1, 2} {
		store := &failingAssemblyCache{failAt: failAt}
		live := &briefScriptedLLM{}
		cached := llm.NewCachedClient(live, "test-model", store, quietLogger())
		ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{Stage: "assembly"})
		item := scraper.RawItem{Source: "vendor", Content: "CVE-2099-1001 and CVE-2099-1002 have different impacts."}
		_, err := NewBriefAssembler(cached).Assemble(ctx, item, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "test cache outage") || len(live.prompts) != 0 {
			t.Fatalf("cache read %d caused unexpected inference: calls=%d err=%v", failAt, len(live.prompts), err)
		}
	}
}

func TestScopeGuidanceLeavesSingleCVERequestUnchanged(t *testing.T) {
	item := scraper.RawItem{Source: "vendor", Title: "CVE-2099-1001", Content: "CVE-2099-1001 affects Example Product."}
	client := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	if _, err := NewBriefAssembler(client).Assemble(context.Background(), item, nil, nil); err != nil {
		t.Fatal(err)
	}
	if client.systems[0] != assemblySystemPrompt(item) {
		t.Fatal("an unrelated single-CVE request changed its cache identity")
	}
}

func TestNVDScopeGuidanceReusesMostRecentPreviousAssembly(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := scraper.RawItem{Source: "nvd", Title: "CVE-2099-1001", Content: "CVE-2099-1001 and CVE-2099-1002 have different impacts."}
	ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{Stage: "assembly"})
	probe := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	if _, err := NewBriefAssembler(probe).Assemble(ctx, item, nil, nil); err != nil {
		t.Fatal(err)
	}
	live := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	cached := llm.NewCachedClient(live, "test-model", db, quietLogger())
	priorSystem := compactAdvisorySystemPrompt + nvdAssemblyPrivilegeGuidance + nvdAssemblyVersionConflictGuidance + nvdPackageScopeGuidance
	var seed generatedBrief
	if err := cached.GenerateStructured(ctx, probe.prompts[0], priorSystem, briefResponseSchema, &seed); err != nil {
		t.Fatal(err)
	}
	if _, err := NewBriefAssembler(cached).Assemble(ctx, item, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(live.prompts) != 1 {
		t.Fatalf("cached previous NVD assembly caused %d provider calls, want 1 seed call", len(live.prompts))
	}
}

func TestBSIAssemblyUsesCompactAdvisoryProfile(t *testing.T) {
	item := scraper.RawItem{Source: "bsi", Title: "Vendor advisory", Content: "CVE-2099-1001 affects Example Product."}
	client := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	if _, err := NewBriefAssembler(client).Assemble(context.Background(), item, nil, nil); err != nil {
		t.Fatal(err)
	}
	if client.systems[0] != compactAdvisorySystemPrompt || len(compactAdvisorySystemPrompt) >= len(briefSystemPrompt) {
		t.Fatal("BSI advisory did not use the shorter advisory profile")
	}
	t.Logf("system prompt bytes: full=%d compact=%d", len(briefSystemPrompt), len(compactAdvisorySystemPrompt))
	if !strings.Contains(client.systems[0], sigmaStructureGuidance) || !strings.Contains(client.systems[0], "QUALITY REQUIREMENTS:") {
		t.Fatal("compact profile lost detection structure or quality requirements")
	}
}

func TestBSIAssemblyReusesPreviousFullPromptCache(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := scraper.RawItem{Source: "bsi", Title: "Vendor advisory", Content: "CVE-2099-1001 affects Example Product."}
	ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{Stage: "assembly"})
	probe := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	if _, err := NewBriefAssembler(probe).Assemble(ctx, item, nil, nil); err != nil {
		t.Fatal(err)
	}
	live := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	cached := llm.NewCachedClient(live, "test-model", db, quietLogger())
	var seed generatedBrief
	if err := cached.GenerateStructured(ctx, probe.prompts[0], briefSystemPrompt, briefResponseSchema, &seed); err != nil {
		t.Fatal(err)
	}
	if _, err := NewBriefAssembler(cached).Assemble(ctx, item, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(live.prompts) != 1 {
		t.Fatalf("cached previous BSI assembly caused %d provider calls, want 1 seed call", len(live.prompts))
	}
}
