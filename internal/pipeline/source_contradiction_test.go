package pipeline

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// A source can contradict itself: the record of an Apache CouchDB flaw was
// titled "Authenticated blind SSRF" over a description of an unauthenticated
// attacker, and NVD, the CNA and CISA-ADP score one CVE independently. The
// checker held the brief to one statement, the repair replaced the brief's
// statement with it, and the next check held the brief to the other. No
// repair settles that, so the brief was given up and a widely reported CVE
// stayed without one.
//
// The check of a whole brief is now told to report such a contradiction as a
// minor omission, the one kind that neither blocks a brief nor starts a repair
// (TestGroundingCheckMinorOmissionIsAdvisory pins that).
//
// What the model does with the instruction shows only on real traffic. What
// can go wrong before that, and is tested here:
//
//   - the check of a whole brief is not told;
//   - the instruction names a kind that blocks, or one the report cannot hold;
//   - the exception grows past scores and prerequisites. A record that names
//     two fixed releases, or two version bounds, has one that is wrong, and a
//     brief with the wrong one must stay blocked; so must a severity label and
//     an exploitation status, which have rules of their own, a fact the brief
//     leaves out altogether, the score or prerequisite of another CVE in the
//     same source, a statement put in the mouth of an assessor who did not
//     make it, and what an article says against the record;
//   - a partial check is told: its report holds unsupported claims only, and
//     an answer of another kind fails that check;
//   - a check that an earlier release deferred is told: its stored answer is
//     found by the request that release sent, and a longer request never
//     finds it;
//   - the repair is told to keep a statement. A repair that keeps a flagged
//     statement is given up without a second check (keptFlaggedClaims), so the
//     repair's guidance has to stay what it was;
//   - the instruction is written into a system prompt. System prompts identify
//     the processing policy, so that would discard every candidate in flight
//     (TestExistingNVDAssemblyCheckpointResumesGrounding pins the identity).
func TestSourceContradictionIsReportedAsAMinorOmission(t *testing.T) {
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
	if !strings.Contains(request, sourceContradictionCheck) {
		t.Error("the check of a whole brief is not told how to judge a source that contradicts itself")
	}
	if !strings.Contains(sourceContradictionCheck, `as kind "`+groundingKindOmission+`"`) {
		t.Error("the instruction does not ask for the kind that never blocks a brief")
	}
	for _, kept := range []string{
		"only within the record of the CVE the brief speaks about",
		"do not report the contradicting statement as material_omission",
		"an article against the record",
		"does not state at all is still a material_omission",
		"that does not make it is an unsupported_claim",
		"Affected versions", "fixed releases", "exploitation status", "severity field",
	} {
		if !strings.Contains(sourceContradictionCheck, kept) {
			t.Errorf("the exception no longer leaves %q to the rules that block it", kept)
		}
	}
	if strings.Contains(system, strings.TrimSpace(sourceContradictionCheck)) {
		t.Error("the instruction is part of a system prompt, which identifies the processing policy")
	}

	if _, err := checker.checkClaims(context.Background(), "CVE-2099-7001", source, brief); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	if strings.Contains(request, sourceContradictionCheck) {
		t.Error("a partial check is asked for a kind of finding its report cannot hold")
	}

	pipe := &Pipeline{grounding: checker}
	if pipe.groundingCheckerFor(&processingCandidate{}).retained {
		t.Error("an ordinary check is treated as one an earlier release deferred, and is never told")
	}
	deferred := pipe.groundingCheckerFor(&processingCandidate{GroundingDeferredLegacy: true})
	if !deferred.retained {
		t.Fatal("a check that an earlier release deferred is not marked: its request would change")
	}
	exact := *checker
	exact.retained = true
	if _, err := exact.Check(context.Background(), "CVE-2099-7001", source, brief); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	if strings.Contains(request, sourceContradictionCheck) {
		t.Error("a check that an earlier release deferred is asked with a longer request and never finds its stored answer")
	}

	for name, item := range map[string]scraper.RawItem{
		"a source that lists no assessors": {Source: "oss-security"},
		"an NVD record":                    {Source: "nvd", Metadata: map[string]string{"cvss": "7.5", scraper.CVSSAssessmentsKey: "7.5 assessed by CISA-ADP (Secondary)"}},
	} {
		if _, err := checker.repair(context.Background(), "CVE-2099-7001", source, brief, []string{"title: unsupported"}, repairGuidance(item)); !errors.Is(err, stop) {
			t.Fatal(err)
		}
		if strings.Contains(request, strings.TrimSpace(sourceContradictionCheck)) {
			t.Errorf("%s: the repair is told the checker's rule", name)
		}
	}
	for name, prompt := range map[string]string{"grounding": groundingSystem, "claim grounding": groundingClaimsSystem, "repair": groundingRepairSystemPrompt, "assembly": briefSystemPrompt} {
		if strings.Contains(prompt, strings.TrimSpace(sourceContradictionCheck)) {
			t.Errorf("the %s system prompt carries the rule; it belongs to the request", name)
		}
	}
}
