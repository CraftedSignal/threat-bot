package pipeline

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// CVE-2026-19706 had affected and unaffected OpenShift packages under the
// same product. The repair recheck still found the distinction missing.
func TestNVDAssemblySpecifiesPackageLevelScope(t *testing.T) {
	const valid = `{"id":"x","slug":"x","title":"Example notice","summary":"Example notice.","severity":"medium","content":"Example notice."}`
	live := &briefScriptedLLM{replies: []briefLLMReply{{text: valid}}}
	item := scraper.RawItem{Source: "nvd", Content: "Red Hat OpenShift has affected and unaffected packages."}
	if _, err := NewBriefAssembler(live).Assemble(context.Background(), item, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, phrase := range []string{"PACKAGE-LEVEL APPLICABILITY", "do not list unaffected packages as affected", "do not generalize", "version-specific exceptions", "defaultStatus"} {
		if !strings.Contains(live.systems[0], phrase) {
			t.Fatalf("assembly guidance lacks %q", phrase)
		}
	}
}

func TestNVDPackageScopeReusesPriorAssemblyCache(t *testing.T) {
	const valid = `{"id":"x","slug":"x","title":"Example notice","summary":"Example notice.","severity":"medium","content":"Example notice."}`
	db := mustOpenTestDB(t)
	defer db.Close()
	ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{Stage: "assembly"})
	item := scraper.RawItem{Source: "nvd", Content: "Example notice."}
	live := &briefScriptedLLM{replies: []briefLLMReply{{text: valid}, {text: valid}}}
	if _, err := NewBriefAssembler(live).Assemble(ctx, item, nil, nil); err != nil {
		t.Fatal(err)
	}
	cached := llm.NewCachedClient(live, "test-model", db, quietLogger())
	var seed generatedBrief
	oldSystem := assemblySystemPrompt(item) + nvdAssemblyPrivilegeGuidance + nvdAssemblyVersionConflictGuidance
	if err := cached.GenerateStructured(ctx, live.prompts[0], oldSystem, briefResponseSchema, &seed); err != nil {
		t.Fatal(err)
	}
	if _, err := NewBriefAssembler(cached).Assemble(ctx, item, nil, nil); err != nil || len(live.prompts) != 2 {
		t.Fatalf("prior exact cache was not reused: provider calls=%d err=%v", len(live.prompts), err)
	}
}

func TestNVDPackageScopeEvidenceReachesInitialAssembly(t *testing.T) {
	const cve = "CVE-2026-19706"
	const product = "Red Hat OpenShift Container Platform 4"
	v := NewCVEVerifier(nil, nil)
	v.cache[cve] = verifiedAssemblyMeta(cve, product, "")
	v.cache[cve].CNAFacts = []cnaSourceFact{
		{CVEID: cve, Product: product, Kind: "affected", Text: `{"vendor":"Red Hat","product":"Red Hat OpenShift Container Platform 4","packageName":"openshift4/ose-agent-installer-csr-approver-rhel8","defaultStatus":"affected"}`},
		{CVEID: cve, Product: product, Kind: "affected", Text: `{"vendor":"Red Hat","product":"Red Hat OpenShift Container Platform 4","packageName":"openshift4/ose-agent-installer-orchestrator-rhel8","defaultStatus":"unaffected"}`},
		{CVEID: cve, Product: product, Kind: "affected", Text: `{"vendor":"Red Hat","product":"Red Hat OpenShift Container Platform 4","packageName":"example-versioned-package","defaultStatus":"unaffected","versions":[{"status":"affected","version":"1.0","lessThan":"2.0"}]}`},
	}
	p, prompts := evidenceAssemblyPipeline(t, v)
	item := scraper.RawItem{Source: "nvd", Title: cve, Content: "OpenShift advisory " + cve}
	if _, err := p.assembleWithVerifiedEvidence(context.Background(), item, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, fact := range v.cache[cve].CNAFacts {
		encoded, err := json.Marshal(fact)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains((*prompts)[0], string(encoded)) {
			t.Errorf("initial assembly evidence lacks scoped fact %s", encoded)
		}
	}
}
