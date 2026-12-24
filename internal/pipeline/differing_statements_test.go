package pipeline

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// A source can state one fact in more than one place and differently: the
// record of an Apache CouchDB flaw was titled "Authenticated blind SSRF" over a
// description of an unauthenticated attacker, and NVD, the CNA and CISA-ADP
// score one CVE independently. The checker held the brief to one statement,
// the repair replaced the brief's statement with it, and the next check held
// the brief to the other. No repair settles that, so the brief was given up
// and a widely reported CVE stayed without one.
//
// What the model does with the instruction shows only on real traffic. What
// can go wrong before that, and is tested here:
//
//   - the check of a whole brief is not told how to judge such a source;
//   - a partial check is told: it may only report claims that are present, and
//     a request for a second statement breaks that contract;
//   - the repair is not told, so it keeps replacing one statement with the
//     other; this has to hold for a source that lists no assessors, which is
//     where the repair got no guidance at all;
//   - the repair's guidance displaces what an NVD repair is already told;
//   - the instruction is written into a system prompt. System prompts identify
//     the processing policy, so that would discard every candidate in flight
//     (TestExistingNVDAssemblyCheckpointResumesGrounding pins the identity).
func TestDifferingSourceStatementsAreJudgedAndRepairedByOneRule(t *testing.T) {
	const (
		source = "CVE-2099-7001: Example Store: Authenticated blind request forgery. An unauthenticated attacker can make the server send requests."
		brief  = "title: Example Store request forgery\ncontent: An unauthenticated attacker can make the server send requests.\n"
	)
	stop := errors.New("request captured")
	var request, system string
	checker := NewGroundingChecker(referenceTestLLM{respond: func(_ context.Context, prompt, sys string, _ *llm.Schema, _ any) error {
		request, system = prompt, sys
		return stop
	}})

	if _, err := checker.Check(context.Background(), "CVE-2099-7001", source, brief); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	if !strings.Contains(request, differingStatementsCheck) {
		t.Error("the check of a whole brief is not told how to judge statements of the source that differ")
	}
	if strings.Contains(system, strings.TrimSpace(differingStatementsCheck)) {
		t.Error("the instruction is part of a system prompt, which identifies the processing policy")
	}

	if _, err := checker.checkClaims(context.Background(), "CVE-2099-7001", source, brief); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	if strings.Contains(request, differingStatementsCheck) {
		t.Error("a partial check is asked for statements that are not part of what it checks")
	}

	for name, item := range map[string]scraper.RawItem{
		"a source that lists no assessors": {Source: "oss-security"},
		"an NVD record":                    {Source: "nvd", Metadata: map[string]string{"cvss": "7.5", scraper.CVSSAssessmentsKey: "7.5 assessed by CISA-ADP (Secondary)"}},
	} {
		guidance := repairGuidance(item)
		if _, err := checker.repair(context.Background(), "CVE-2099-7001", source, brief, []string{"title: unsupported"}, guidance); !errors.Is(err, stop) {
			t.Fatal(err)
		}
		if !strings.Contains(request, differingStatementsRepair) {
			t.Errorf("%s: the repair is not told to keep both statements", name)
		}
		if item.Source == "nvd" && (!strings.Contains(request, nvdAssemblyVersionConflictGuidance) || !strings.Contains(request, strings.TrimSpace(cvssAssessorInstruction))) {
			t.Errorf("%s: the repair lost guidance it was already given", name)
		}
	}
	for name, prompt := range map[string]string{"grounding": groundingSystem, "claim grounding": groundingClaimsSystem, "repair": groundingRepairSystemPrompt, "assembly": briefSystemPrompt} {
		if strings.Contains(prompt, strings.TrimSpace(differingStatementsRepair)) || strings.Contains(prompt, strings.TrimSpace(differingStatementsCheck)) {
			t.Errorf("the %s system prompt carries the rule; it belongs to the request", name)
		}
	}
}
