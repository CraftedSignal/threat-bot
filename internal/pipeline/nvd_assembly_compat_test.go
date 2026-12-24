package pipeline

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

func TestNVDAssemblyLegacyCacheStillGetsGrounding(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{Stage: "assembly"})
	item := scraper.RawItem{SourceID: "nvd:CVE-2026-137274", Source: "nvd", Title: "CVE-2026-137274", Content: "This makes it possible for authenticated attackers, with custom-level access and above, to include and execute arbitrary .php files on the server."}
	legacy := `{"id":"legacy","slug":"legacy","title":"Authenticated file inclusion","summary":"Authenticated file inclusion.","severity":"medium","content":"## Overview\nAuthenticated file inclusion.\n\n## Recommendation\nReview the vendor advisory.","affected_products":["Example"],"ttps":[{"tactic_id":"TA0004","tactic_name":"Privilege Escalation","technique_id":"T1068","technique_name":"Exploitation for Privilege Escalation","evidence":"This makes it possible for authenticated attackers, with custom-level access and above, to include and execute arbitrary .php files on the server."}]}`
	current := strings.Replace(legacy, "Authenticated file inclusion", "Current generation", 1)
	live := &briefScriptedLLM{replies: []briefLLMReply{{text: legacy}, {text: legacy}, {text: current}}}
	// Capture the precise user prompt, then seed the cache as an older binary did.
	if _, err := NewBriefAssembler(live).Assemble(ctx, item, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(live.systems[0], "existing permissions alone") {
		t.Fatal("NVD request lacks the narrow observed-case instruction")
	}
	cached := llm.NewCachedClient(live, "test-model", db, quietLogger())
	var seed generatedBrief
	if err := cached.GenerateStructured(ctx, live.prompts[0], compactAdvisorySystemPrompt, briefResponseSchema, &seed); err != nil {
		t.Fatal(err)
	}
	wrapped := llm.NewPrefetchClient(cached, &llm.VertexBatch{}, 32, quietLogger())
	brief, err := NewBriefAssembler(wrapped).Assemble(ctx, item, nil, nil)
	if err != nil || len(live.prompts) != 2 || !strings.Contains(brief, "TA0004") {
		t.Fatalf("old cache was not reused: provider calls=%d err=%v brief=%s", len(live.prompts), err, brief)
	}
	checks := 0
	checker := NewGroundingChecker(referenceTestLLM{respond: func(_ context.Context, _, _ string, _ *llm.Schema, out any) error {
		checks++
		return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"ttps","brief_quote":"TA0004","reason":"Existing access does not establish privilege escalation."}]}`, out)
	}})
	result, err := checker.Check(context.Background(), item.Title, item.Content, brief)
	if err != nil || checks != 1 || result.Grounded {
		t.Fatalf("legacy cache bypassed grounding: result=%+v checks=%d err=%v", result, checks, err)
	}
	checks = 0
	// The pipeline's own check must reach the cached brief. Its only finding
	// disputes the technique mapping, which is removed in code: no repair or
	// recheck is paid for, and the mapping is not published.
	p := New(Config{DB: db, Logger: quietLogger(), LLMClient: referenceTestLLM{respond: func(ctx context.Context, _, _ string, _ *llm.Schema, out any) error {
		switch llm.CallMetadataFromContext(ctx).Stage {
		case "grounding":
			checks++
			return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"ttps","brief_quote":"TA0004","reason":"Existing access does not establish privilege escalation."}]}`, out)
		default:
			t.Fatalf("cached assembly caused unexpected %q call", llm.CallMetadataFromContext(ctx).Stage)
			return nil
		}
	}}})
	state := processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1}
	if err := p.processCandidate(context.Background(), p.processingInputKey(item), state); err != nil || checks != 1 {
		t.Fatalf("cached assembly did not reach pipeline grounding: checks=%d err=%v", checks, err)
	}
	drafts := 0
	for draft, err := range db.DraftsWithStatus(storage.StatusPending) {
		if err != nil {
			t.Fatal(err)
		}
		drafts++
		if strings.Contains(draft.BriefYAML, "TA0004") || strings.Contains(draft.BriefYAML, "T1068") {
			t.Fatalf("unsupported mapping from the legacy cache was kept: %s", draft.BriefYAML)
		}
	}
	if drafts != 1 {
		t.Fatalf("checked legacy brief produced %d drafts, want 1", drafts)
	}
	var seedCurrent generatedBrief
	if err := cached.GenerateStructured(ctx, live.prompts[0], live.systems[0], briefResponseSchema, &seedCurrent); err != nil {
		t.Fatal(err)
	}
	brief, err = NewBriefAssembler(wrapped).Assemble(ctx, item, nil, nil)
	if err != nil || len(live.prompts) != 3 || !strings.Contains(brief, "Current generation") {
		t.Fatalf("current cache must take precedence: provider calls=%d err=%v brief=%s", len(live.prompts), err, brief)
	}
}

func TestNVDGuidanceLeavesOtherSourcesUnchanged(t *testing.T) {
	const valid = `{"id":"x","slug":"x","title":"Example notice","summary":"Example notice.","severity":"medium","content":"Example notice."}`
	for _, source := range []string{"nvd", "ghsa", "bsi"} {
		live := &briefScriptedLLM{replies: []briefLLMReply{{text: valid}}}
		item := scraper.RawItem{Source: source, Content: "Example notice."}
		if _, err := NewBriefAssembler(live).Assemble(context.Background(), item, nil, nil); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(live.systems[0], nvdAssemblyPrivilegeGuidance); got != (source == "nvd") {
			t.Fatalf("source %q has NVD guidance=%v", source, got)
		}
		if source != "nvd" && live.systems[0] != assemblySystemPrompt(item) {
			t.Fatalf("source %q system prompt changed", source)
		}
	}
}

type failingAssemblyCache struct {
	reads, failAt int
}

func (c *failingAssemblyCache) GetLLMCache(string) (string, bool, error) {
	c.reads++
	if c.reads == c.failAt {
		return "", false, errors.New("test cache outage")
	}
	return "", false, nil
}

func (*failingAssemblyCache) PutLLMCache(string, string) error { return nil }

func TestNVDAssemblyDoesNotPayOnAnyCacheReadError(t *testing.T) {
	for _, failAt := range []int{1, 2, 3, 4} {
		store := &failingAssemblyCache{failAt: failAt}
		live := &briefScriptedLLM{}
		cached := llm.NewCachedClient(live, "test-model", store, quietLogger())
		wrapped := llm.NewPrefetchClient(cached, &llm.VertexBatch{}, 32, quietLogger())
		ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{Stage: "assembly"})
		_, err := NewBriefAssembler(wrapped).Assemble(ctx, scraper.RawItem{Source: "nvd", Content: "Example notice."}, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "test cache outage") || len(live.prompts) != 0 || store.reads != failAt {
			t.Fatalf("read %d: unexpected result: reads=%d calls=%d err=%v", failAt, store.reads, len(live.prompts), err)
		}
	}
}

func TestNVDAssemblyWorksWhenNoCacheIsConfigured(t *testing.T) {
	const valid = `{"id":"x","slug":"x","title":"Example notice","summary":"Example notice.","severity":"medium","content":"Example notice."}`
	for _, cached := range []bool{false, true} {
		live := &briefScriptedLLM{replies: []briefLLMReply{{text: valid}}}
		var client llm.Client = live
		if cached {
			client = llm.NewCachedClient(client, "test-model", nil, quietLogger())
		}
		client = llm.NewPrefetchClient(client, &llm.VertexBatch{}, 32, quietLogger())
		ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{Stage: "assembly"})
		if _, err := NewBriefAssembler(client).Assemble(ctx, scraper.RawItem{Source: "nvd", Content: "Example notice."}, nil, nil); err != nil {
			t.Fatalf("cached=%v: %v", cached, err)
		}
		if len(live.prompts) != 1 || !strings.Contains(live.systems[0], nvdAssemblyPrivilegeGuidance) {
			t.Fatalf("cached=%v: expected one current generation", cached)
		}
	}
}

func TestExistingNVDAssemblyCheckpointResumesGrounding(t *testing.T) {
	const legacyPolicy = "c05ecfd7846d565f717a408964254640d915bda165e3c575854198b1845e11b3"
	db := mustOpenTestDB(t)
	defer db.Close()
	checks := 0
	client := referenceTestLLM{respond: func(ctx context.Context, _, _ string, _ *llm.Schema, out any) error {
		if llm.CallMetadataFromContext(ctx).Stage != "grounding" {
			t.Fatalf("checkpoint bought unexpected %q work", llm.CallMetadataFromContext(ctx).Stage)
		}
		checks++
		return errors.New("test grounding outage")
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	if p.processingPolicyKey() != legacyPolicy {
		t.Fatal("existing policy identity changed")
	}
	item := scraper.RawItem{SourceID: "nvd:CVE-2026-137274", Source: "nvd", Title: "CVE-2026-137274", Content: strings.Repeat("Authenticated Windows process access. ", 40), Enriched: true}
	state := processingCandidate{Item: item, BriefYAML: validWindowsPathBriefYAML, Score: 5, Confidence: 1, PolicyKey: legacyPolicy, EvidenceKey: p.processingKey(item)}
	payload, err := yaml.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PutProcessingCheckpoint(storage.ProcessingCheckpoint{SourceID: item.SourceID, InputKey: p.processingInputKey(item), Payload: string(payload), RetryAt: time.Time{}}); err != nil {
		t.Fatal(err)
	}
	err = p.processItem(context.Background(), item)
	if err == nil || !strings.Contains(err.Error(), "test grounding outage") || checks != 1 {
		t.Fatalf("legacy checkpoint did not resume at grounding: checks=%d err=%v", checks, err)
	}
}
