package pipeline

import (
	"context"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/sigma"
)

// These tests inspect the real assembler's external request. The provider is
// replaced so an instruction regression never requires paid inference.
func TestFirstPassAssemblySeparatesRuleDetectionFromObservedAttacks(t *testing.T) {
	item := scraper.RawItem{Source: "sigma-hq", Title: "Potential DLL side loading", Content: "Detects a DLL loaded from a writable directory. False positives: legitimate applications.", SigmaRule: &scraper.SigmaRule{Title: "Potential DLL side loading", Tags: []string{"attack.defense-evasion", "attack.t1574.002"}}}
	client := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	_, err := NewBriefAssembler(client).Assemble(context.Background(), item, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"SIGMA RULE SOURCE", "detection logic and ATT&CK tags do not establish an observed attack", "persistence", "source-supported detection behavior"} {
		if !strings.Contains(client.systems[0], want) {
			t.Errorf("rule-source request omitted %q", want)
		}
	}
	if !strings.Contains(client.prompts[0], item.Content) {
		t.Fatal("rule-source guidance displaced the original evidence")
	}
}

func TestFirstPassAssemblyTreatsExtractedMappingsAsUnverifiedCandidates(t *testing.T) {
	item := scraper.RawItem{Source: "vendor", Title: "Authenticated template inclusion", Content: "An authenticated administrator can include a local template using existing permissions. No increase in privilege is described."}
	extraction := &ExtractionResult{Tactics: []string{"Privilege Escalation", "Persistence"}, Techniques: []string{"T1068"}, Summary: "Authenticated template inclusion."}
	client := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	if _, err := NewBriefAssembler(client).Assemble(context.Background(), item, extraction, nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"EXTRACTED ATT&CK CANDIDATES", "not independent evidence", "verify each mapping against the original source or verified primary evidence", "Keep mappings supported by the described behavior"} {
		if !strings.Contains(client.systems[0], want) {
			t.Errorf("extraction request omitted %q", want)
		}
	}
	for _, evidence := range []string{item.Content, "Privilege Escalation", "T1068"} {
		if !strings.Contains(client.prompts[0], evidence) {
			t.Errorf("generation lost supplied context %q", evidence)
		}
	}
}

func TestFirstPassAssemblyPreservesBranchSpecificRemedies(t *testing.T) {
	for _, tc := range []struct {
		name, content, primary string
	}{
		{"qualified update", "Example Mail Server 2019 CU15 is fixed by the CU15 SU; Example Mail Server 2016 CU23 requires the CU23 SU. Keep the 2019 and 2016 updates separate.", ""},
		{"service pack", "Example Reporting Server 2022 SP3 is fixed in 2022 SP3 CU4. The 2024 SP1 branch is fixed in 2024 SP1 CU2.", ""},
		{"independent branches", "CVE-2099-1001 is fixed in releases 10.11.14, 11.4.8 and 11.8.4. Each supported branch needs its own update.", ""},
		{"branches with cvss metric", "Example Database fixes are 5.2.9 for the 5.2 branch and 6.1.4 for the 6.1 branch. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N. CVSS base score: 5.4.", ""},
		{"verified primary only", "The vendor has released security updates.", "Example Database fixes: release 5.2.9 for the 5.2 branch and release 6.1.4 for the 6.1 branch."},
		{"unknown fixed release", "CVE-2099-1001 affects Example Appliance 3.2. A fixed version is not yet available; the vendor recommends disabling the exposed handler.", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := scraper.RawItem{Source: "vendor", Title: "Vendor security update", Content: tc.content}
			client := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
			if _, err := NewBriefAssembler(client).assemble(context.Background(), item, nil, nil, tc.primary); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"RELEASE-SPECIFIC REMEDIATION", "every supplied affected branch and its own fixed release", "SP/CU/SU qualifiers", "do not invent a fixed version", "keep any supplied workaround"} {
				if !strings.Contains(client.systems[0], want) {
					t.Errorf("remediation request omitted %q", want)
				}
			}
			if !strings.Contains(client.prompts[0], tc.content) || tc.primary != "" && !strings.Contains(client.prompts[0], tc.primary) {
				t.Fatal("remediation guidance dropped source or verified primary evidence")
			}
		})
	}
}

func TestFirstPassAssemblyLeavesUnrelatedRequestsUnchanged(t *testing.T) {
	for _, tc := range []struct {
		name, content string
		extraction    *ExtractionResult
		rules         []sigma.Rule
	}{
		{name: "ordinary advisory", content: "Example Product is affected before 1.2.4; update to the fixed version 1.2.4."},
		{name: "one release branch", content: "Versions 1.2.1 and 1.2.2 are affected; version 1.2.3 fixes the issue."},
		{name: "product extraction only", content: "Example Product is affected.", extraction: &ExtractionResult{AffectedProducts: []string{"Example Product"}}},
		{name: "related rule is not source", content: "A vendor notice about Example Product.", rules: []sigma.Rule{{Title: "Potential persistence", Tags: []string{"attack.persistence"}}}},
		{name: "unrelated update numbers", content: "The status dashboard has panels 1.2 and 3.4. Its daily update reports normal service."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := scraper.RawItem{Source: "vendor", Title: "Vendor notice", Content: tc.content}
			client := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
			if _, err := NewBriefAssembler(client).Assemble(context.Background(), item, tc.extraction, tc.rules); err != nil {
				t.Fatal(err)
			}
			if client.systems[0] != briefSystemPrompt {
				t.Fatal("unrelated request changed its exact system/cache identity")
			}
		})
	}
}

func TestFirstPassAssemblyDoesNotTreatCVSSMetricsAsReleaseBranches(t *testing.T) {
	for _, tc := range []struct {
		name, content, primary string
	}{
		{"structured primary metric", "Example Harbor is affected through 2.3 and fixed in 2.4.", `Verified primary CVE evidence. A record-wide solution is not a fix for every product.
{"cve_id":"CVE-2099-4001","product":"Example Harbor","kind":"solution","text":"Update Example Harbor to at least 2.4."}
{"cve_id":"CVE-2099-4001","product":"Example Harbor","kind":"metric","text":"{\"cvssV3_1\":{\"version\":\"3.1\",\"vectorString\":\"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N\",\"baseScore\":5.4}}"}
{"cve_id":"CVE-2099-4001","product":"Example Harbor","kind":"affected","text":"{\"versions\":[{\"version\":\"0\",\"lessThanOrEqual\":\"2.3\",\"status\":\"affected\"}]}"}`},
		{"source vector and score", "Example Harbor is affected through 2.3 and fixed in 2.4. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N. CVSS base score: 5.4.", ""},
		{"source metric version", "Example Harbor is affected through 2.3 and fixed in 2.4. CVSS v3.1 score 5.4.", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := scraper.RawItem{Source: "nvd", Title: "Example Harbor CVE-2099-4001", Content: tc.content}
			client := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
			if _, err := NewBriefAssembler(client).assemble(context.Background(), item, nil, nil, tc.primary); err != nil {
				t.Fatal(err)
			}
			if client.systems[0] != compactAdvisorySystemPrompt+nvdAssemblyPrivilegeGuidance+nvdAssemblyVersionConflictGuidance+nvdPackageScopeGuidance {
				t.Fatal("metric version/score changed an ordinary single-branch NVD request")
			}
			if !strings.Contains(client.prompts[0], tc.content) || tc.primary != "" && !strings.Contains(client.prompts[0], tc.primary) {
				t.Fatal("release-guidance selection removed evidence from the model request")
			}
		})
	}
}

func TestFirstPassAssemblyReusesExactPreviousTargetedRequest(t *testing.T) {
	for _, tc := range []struct {
		name           string
		item           scraper.RawItem
		extraction     *ExtractionResult
		previousSystem string
	}{
		{"sigma", scraper.RawItem{Source: "sigma-hq", Content: "Detects a service binary launched from a writable path.", SigmaRule: &scraper.SigmaRule{Title: "Service binary"}}, nil, briefSystemPrompt},
		{"extraction", scraper.RawItem{Source: "vendor", Content: "An authenticated administrator includes a local template."}, &ExtractionResult{Tactics: []string{"Privilege Escalation"}}, briefSystemPrompt},
		{"qualified fixes", scraper.RawItem{Source: "vendor", Content: "Example Mail 2022 SP2 CU3 fixes CVE-2099-1001."}, nil, briefSystemPrompt},
		{"existing nvd guidance", scraper.RawItem{Source: "nvd", Content: "CVE-2099-1001 affects Example Mail; 2022 SP2 CU3 fixes it."}, nil, compactAdvisorySystemPrompt + nvdAssemblyPrivilegeGuidance + nvdAssemblyVersionConflictGuidance + nvdPackageScopeGuidance},
		{"existing scoped nvd guidance", scraper.RawItem{Source: "nvd", Content: "CVE-2099-1001 and CVE-2099-1002 affect Example Mail. The 2022 SP2 CU3 security update is a partial mitigation."}, nil, compactAdvisorySystemPrompt + nvdAssemblyPrivilegeGuidance + nvdAssemblyVersionConflictGuidance + nvdPackageScopeGuidance +
			"\n\nTreat a partial mitigation as partial: preserve the stated limits and do not describe it as a complete fix unless the evidence says so." +
			"\n\nDo not transfer a claim between CVEs: bind each impact, prerequisite, affected product and remedy to the specific CVE supported by the evidence; use a cross-reference when its context unambiguously resolves it, and leave ambiguous links unresolved."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{Stage: "assembly"})
			probe := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
			if _, err := NewBriefAssembler(probe).Assemble(ctx, tc.item, tc.extraction, nil); err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(probe.systems[0], tc.previousSystem) {
				t.Fatal("targeted guidance changed or displaced the previous source-specific instructions")
			}
			live := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
			cached := llm.NewCachedClient(live, "test-model", db, quietLogger())
			var seed generatedBrief
			if err := cached.GenerateStructured(ctx, probe.prompts[0], tc.previousSystem, briefResponseSchema, &seed); err != nil {
				t.Fatal(err)
			}
			if _, err := NewBriefAssembler(cached).Assemble(ctx, tc.item, tc.extraction, nil); err != nil {
				t.Fatal(err)
			}
			if len(live.prompts) != 1 {
				t.Fatalf("legacy assembly bought new inference: provider calls=%d, want seed only", len(live.prompts))
			}
		})
	}
}

func TestFirstPassAssemblyCurrentCachePrecedesPreviousRequest(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{Stage: "assembly"})
	item := scraper.RawItem{Source: "sigma-hq", Content: "Detects a service binary in an unusual path.", SigmaRule: &scraper.SigmaRule{Title: "Service binary"}}
	probe := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}}}
	if _, err := NewBriefAssembler(probe).Assemble(ctx, item, nil, nil); err != nil {
		t.Fatal(err)
	}
	live := &briefScriptedLLM{replies: []briefLLMReply{{text: scopeGuidanceTestBrief}, {text: strings.Replace(scopeGuidanceTestBrief, "Vendor notice", "Current generation", 1)}}}
	cached := llm.NewCachedClient(live, "test-model", db, quietLogger())
	for _, system := range []string{briefSystemPrompt, probe.systems[0]} {
		var seed generatedBrief
		if err := cached.GenerateStructured(ctx, probe.prompts[0], system, briefResponseSchema, &seed); err != nil {
			t.Fatal(err)
		}
	}
	brief, err := NewBriefAssembler(cached).Assemble(ctx, item, nil, nil)
	if err != nil || len(live.prompts) != 2 || !strings.Contains(brief, "Current generation") {
		t.Fatalf("current request did not win: provider calls=%d err=%v brief=%s", len(live.prompts), err, brief)
	}
}

func TestFirstPassAssemblyCacheReadErrorNeverBuysInference(t *testing.T) {
	for _, tc := range []struct {
		item  scraper.RawItem
		reads int
	}{
		{scraper.RawItem{Source: "sigma-hq", Content: "Detects an unusual service binary.", SigmaRule: &scraper.SigmaRule{Title: "Service binary"}}, 2},
		{scraper.RawItem{Source: "nvd", Content: "CVE-2099-1001 and CVE-2099-1002 affect Example Mail. 2022 SP2 CU3 fixes them."}, 6},
	} {
		for failAt := 1; failAt <= tc.reads; failAt++ {
			store := &failingAssemblyCache{failAt: failAt}
			live := &briefScriptedLLM{}
			cached := llm.NewCachedClient(live, "test-model", store, quietLogger())
			ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{Stage: "assembly"})
			_, err := NewBriefAssembler(cached).Assemble(ctx, tc.item, nil, nil)
			if err == nil || !strings.Contains(err.Error(), "test cache outage") || len(live.prompts) != 0 || store.reads != failAt {
				t.Fatalf("%s cache read %d bought inference: calls=%d reads=%d err=%v", tc.item.Source, failAt, len(live.prompts), store.reads, err)
			}
		}
	}
}
