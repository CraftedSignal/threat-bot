package pipeline

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/sigma"
	"gopkg.in/yaml.v3"
)

// scriptedLLM returns its replies in order and records the prompts it got.
type scriptedLLM struct {
	replies []string
	prompts []string
}

func (s *scriptedLLM) Generate(_ context.Context, prompt, _ string) (string, error) {
	s.prompts = append(s.prompts, prompt)
	if len(s.prompts) > len(s.replies) {
		return "", fmt.Errorf("unexpected LLM call %d", len(s.prompts))
	}
	return s.replies[len(s.prompts)-1], nil
}

func (s *scriptedLLM) GenerateJSON(context.Context, string, string, any) error { return nil }

const repairBrief = `id: brief-2026-10-09-repair
slug: 2026-10-repair
title: Repair
summary: A test
severity: high
published_at: "2026-10-09T10:00:00Z"
content: test
rules:
  - title: Valid
    logsource: {category: process_creation, product: windows}
    detection:
      selection:
        Image|endswith: '\tool.exe'
      condition: selection
  - title: Invented modifier
    logsource: {category: process_creation, product: windows}
    detection:
      selection:
        CommandLine|strlen: 500
`

func ruleDetections(t *testing.T, briefYAML string) map[string]map[string]any {
	t.Helper()
	var brief struct {
		Rules []struct {
			Title     string         `yaml:"title"`
			Detection map[string]any `yaml:"detection"`
		} `yaml:"rules"`
	}
	if err := yaml.Unmarshal([]byte(briefYAML), &brief); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, rule := range brief.Rules {
		out[rule.Title] = rule.Detection
	}
	return out
}

// The parser's errors go back to the LLM until the rule is valid, each
// attempt building on the previous one.
func TestRepairRulesFeedsParserErrorsBack(t *testing.T) {
	llm := &scriptedLLM{replies: []string{
		"```yaml\ndetection:\n  selection:\n    CommandLine|re: '^.{500,}$'\n  condition: selection and not filter\n```",
		"selection:\n  CommandLine|re: '^.{500,}$'\ncondition: selection\n",
	}}
	repaired, notes, err := NewBriefAssembler(llm).RepairRules(context.Background(), repairBrief)
	if err != nil {
		t.Fatal(err)
	}

	if len(llm.prompts) != 2 {
		t.Fatalf("expected 2 repair calls, got %d", len(llm.prompts))
	}
	if !strings.Contains(llm.prompts[0], "strlen") || !strings.Contains(llm.prompts[1], "selection and not filter") {
		t.Fatalf("repair prompts do not carry the rule and its errors:\n%s\n---\n%s", llm.prompts[0], llm.prompts[1])
	}
	detections := ruleDetections(t, repaired)
	if problems, warnings := sigma.CheckDetection(detections["Invented modifier"]); problems != nil || warnings != nil {
		t.Fatalf("repaired rule still has problems %q and warnings %q", problems, warnings)
	}
	if detections["Invented modifier"]["condition"] != "selection" {
		t.Fatalf("repaired detection is not the LLM's last reply: %v", detections["Invented modifier"])
	}
	if detections["Valid"]["condition"] != "selection" {
		t.Fatalf("valid rule changed: %v", detections["Valid"])
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "Invented modifier") {
		t.Fatalf("expected one note about the repaired rule, got %q", notes)
	}
}

// A rule the LLM cannot fix stays as it was, and validation rejects it.
func TestRepairRulesLeavesUnfixableRulesForValidation(t *testing.T) {
	llm := &scriptedLLM{replies: []string{"not: [a mapping", "selection:\n  CommandLine|length: 500\n"}}
	repaired, notes, err := NewBriefAssembler(llm).RepairRules(context.Background(), repairBrief)
	if err != nil {
		t.Fatal(err)
	}
	if repaired != repairBrief || len(notes) != 1 || !strings.Contains(notes[0], "still invalid") {
		t.Fatalf("expected the brief unchanged with a still-invalid note, got notes %q", notes)
	}

	cleaned, _, err := NewBriefValidator().Validate(repaired)
	if err != nil {
		t.Fatal(err)
	}
	detections := ruleDetections(t, cleaned)
	if _, kept := detections["Invented modifier"]; kept || len(detections) != 1 {
		t.Fatalf("expected validation to drop the invalid rule, got %v", detections)
	}
}

const parameterBrief = `id: brief-2026-10-09-parameter
slug: 2026-10-parameter
title: Parameter
summary: A test
severity: high
published_at: "2026-10-09T10:00:00Z"
content: test
rules:
  - title: Dump flag
    logsource: {category: process_creation, product: linux}
    detection:
      selection:
        Image|endswith: /mkpassdb
        CommandLine: -dump
      condition: selection
    level: high
`

// A valid rule the parser warns about goes to the LLM too, so an exact
// command-line parameter becomes |contains before publishing.
func TestRepairRulesFixesExactCommandLineParameters(t *testing.T) {
	llm := &scriptedLLM{replies: []string{"selection:\n  Image|endswith: /mkpassdb\n  CommandLine|contains: -dump\ncondition: selection\n"}}
	repaired, notes, err := NewBriefAssembler(llm).RepairRules(context.Background(), parameterBrief)
	if err != nil {
		t.Fatal(err)
	}
	if len(llm.prompts) != 1 || !strings.Contains(llm.prompts[0], "CommandLine|contains") {
		t.Fatalf("expected one repair call carrying the warning, got %q", llm.prompts)
	}
	selection, _ := ruleDetections(t, repaired)["Dump flag"]["selection"].(map[string]any)
	if selection["CommandLine|contains"] != "-dump" || len(notes) != 1 || !strings.Contains(notes[0], "repaired") {
		t.Fatalf("expected the |contains repair to replace the rule, got %v (notes %q)", selection, notes)
	}
}

// A valid rule the LLM cannot clear of warnings stays as written and is
// still published: it is valid Sigma.
func TestRepairRulesKeepsValidRulesTheLLMCannotImprove(t *testing.T) {
	llm := &scriptedLLM{replies: []string{
		"selection:\n  CommandLine|strlen: 5\ncondition: selection\n",
		"selection:\n  CommandLine: -dump\ncondition: selection\n",
	}}
	repaired, notes, err := NewBriefAssembler(llm).RepairRules(context.Background(), parameterBrief)
	if err != nil {
		t.Fatal(err)
	}
	if repaired != parameterBrief || len(notes) != 1 || !strings.Contains(notes[0], "kept as written") {
		t.Fatalf("expected the brief unchanged with a kept-as-written note, got notes %q", notes)
	}
	cleaned, _, err := NewBriefValidator().Validate(repaired)
	if err != nil {
		t.Fatal(err)
	}
	if _, kept := ruleDetections(t, cleaned)["Dump flag"]; !kept {
		t.Fatal("expected validation to keep the valid rule")
	}
}

// A modifier alias the LLM wrote (Field|regex) is rewritten to its Sigma
// form before validation, without spending a repair call.
func TestRepairRulesNormalizesModifierAliases(t *testing.T) {
	brief := `id: brief-2026-10-09-alias
slug: 2026-10-alias
title: Alias
summary: A test
severity: high
published_at: "2026-10-09T10:00:00Z"
content: test
rules:
  - title: Alias
    logsource: {category: process_creation, product: linux}
    detection:
      selection:
        CommandLine|regex: '^find .* -perm'
      condition: selection
`
	llmStub := &scriptedLLM{}
	a := &BriefAssembler{client: llmStub}
	out, _, err := a.RepairRules(context.Background(), brief)
	if err != nil {
		t.Fatal(err)
	}
	if len(llmStub.prompts) != 0 {
		t.Fatalf("no LLM call expected, got %d", len(llmStub.prompts))
	}
	if !strings.Contains(out, "CommandLine|re:") || strings.Contains(out, "|regex") {
		t.Fatalf("alias not normalized:\n%s", out)
	}
}

const testedBrief = `title: Tested
rules:
  - title: Passes
    logsource: {category: process_creation, product: windows}
    detection:
      selection: {Image|endswith: '\rundll32.exe', CommandLine|contains: '\ProgramData\'}
      condition: selection
    tests: &tests
      positive:
        - {name: loader, data: [{Image: 'C:\Windows\System32\rundll32.exe', CommandLine: 'rundll32.exe C:\ProgramData\update.dll,Start'}]}
      negative:
        - {name: control panel, data: [{Image: 'C:\Windows\System32\rundll32.exe', CommandLine: 'rundll32.exe shell32.dll,Control_RunDLL'}]}
  - title: Misses
    logsource: {category: process_creation, product: windows}
    detection:
      selection: {Image|endswith: '\rundl32.exe', CommandLine|contains: '\ProgramData\'}
      condition: selection
    tests: *tests
`

// A rule comes with an event it must match and one it must not. Failure cases:
// a rule that fails them is published; the model is not told which test fails;
// a rule that passes them costs a request.
func TestRulesHaveToPassTheirOwnTests(t *testing.T) {
	const (
		misses  = "selection: {Image|endswith: '\\rundll.exe'}\ncondition: selection\n"
		noisy   = "selection: {Image|endswith: '\\rundll32.exe'}\ncondition: selection\n"
		correct = "selection: {Image|endswith: '\\rundll32.exe', CommandLine|contains: '\\ProgramData\\'}\ncondition: selection\n"
	)
	for name, tc := range map[string]struct {
		replies []string
		kept    bool
	}{
		"corrected":   {[]string{noisy, correct}, true},
		"not correct": {[]string{misses, noisy}, false},
	} {
		t.Run(name, func(t *testing.T) {
			client := &scriptedLLM{replies: tc.replies}
			repaired, notes, err := NewBriefAssembler(client).RepairRules(context.Background(), testedBrief)
			if err != nil {
				t.Fatal(err)
			}
			if len(client.prompts) != 2 || !strings.Contains(client.prompts[0], `positive test "loader" does not match`) || !strings.Contains(client.prompts[1], "control panel") && tc.kept {
				t.Fatalf("%d requests; they have to name the failed test:\n%s", len(client.prompts), strings.Join(client.prompts, "\n---\n"))
			}
			detections := ruleDetections(t, repaired)
			if _, kept := detections["Misses"]; kept != tc.kept || detections["Passes"] == nil {
				t.Errorf("rules left: %v, notes %q", detections, notes)
			}
			if len(notes) != 1 || strings.Contains(notes[0], "dropped") == tc.kept {
				t.Errorf("notes = %q", notes)
			}
		})
	}
}

// Failure cases: a rule is dropped because one request failed; stopped paid work
// counts as such a failure.
func TestFailedRepairRequestIsNotTheEndOfARule(t *testing.T) {
	const correct = "selection: {Image|endswith: '\\rundll32.exe', CommandLine|contains: '\\ProgramData\\'}\ncondition: selection\n"
	for name, tc := range map[string]struct {
		failure error
		calls   int
		kept    bool
	}{
		"service failed once": {errors.New("internal error"), 2, true},
		"paid work stopped":   {paidadmission.ErrDeferred, 1, true},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			client := referenceTestLLM{respond: func(_ context.Context, _, _ string, _ *llm.Schema, out any) error {
				if calls++; calls == 1 {
					return tc.failure
				}
				return structuredFromText(correct, out)
			}}
			repaired, notes, err := NewBriefAssembler(client).RepairRules(context.Background(), testedBrief)
			if errors.Is(tc.failure, paidadmission.ErrDeferred) != errors.Is(err, paidadmission.ErrDeferred) {
				t.Errorf("error = %v", err)
			}
			if _, kept := ruleDetections(t, repaired)["Misses"]; kept != tc.kept || calls != tc.calls {
				t.Errorf("kept %t after %d requests, notes %q", kept, calls, notes)
			}
		})
	}
}

// The parser also says when its older output form cannot express a grouping.
// That is no fault of the rule. Failure case: each such rule costs two requests.
func TestGroupedConditionsAreNotRepaired(t *testing.T) {
	const grouped = `title: Grouped
rules:
  - title: Grouped
    logsource: {category: process_creation, product: windows}
    detection:
      a: {Image|endswith: '\a.exe'}
      b: {Image|endswith: '\b.exe'}
      c: {CommandLine|contains: '-c'}
      d: {CommandLine|contains: '-d'}
      condition: (a and c) or (b and not (c and d))
`
	client := &scriptedLLM{}
	repaired, notes, err := NewBriefAssembler(client).RepairRules(context.Background(), grouped)
	if err != nil || len(client.prompts) != 0 || len(notes) != 0 || repaired != grouped {
		t.Errorf("%d requests, notes %q, err %v", len(client.prompts), notes, err)
	}
}
