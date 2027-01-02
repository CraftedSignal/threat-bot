package pipeline

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/sigma"
	"gopkg.in/yaml.v3"
)

const writtenRuleAnswer = `{
 "behaviors": [{"behavior": "w3wp.exe starts cmd.exe", "log_source": "process_creation", "everyday_counterpart": "w3wp.exe starts csc.exe", "decision": "rule"}],
 "rules": [{
  "title": "Shell started by the IIS worker of ExampleApp",
  "description": "Detects a command shell started by the ExampleApp worker process",
  "source_quote": "The worker process started cmd.exe.",
  "category": "process_creation", "product": "windows",
  "matches": [
   {"selection": "parent", "field": "ParentImage", "modifier": "endswith", "values": ["\\w3wp.exe"]},
   {"selection": "parent", "field": "ParentCommandLine", "modifier": "contains", "values": ["ExampleApp"]},
   {"selection": "shell", "field": "Image", "modifier": "endswith", "values": ["\\cmd.exe", "\\powershell.exe"]}
  ],
  "condition": "parent and shell",
  "level": "high",
  "tags": ["attack.execution", "attack.t1059.003"],
  "tests": [
   {"name": "shell", "should_match": true, "event": [{"field": "ParentImage", "value": "C:\\Windows\\System32\\inetsrv\\w3wp.exe"}, {"field": "ParentCommandLine", "value": "w3wp.exe -ap \"ExampleApp\""}, {"field": "Image", "value": "C:\\Windows\\System32\\cmd.exe"}]},
   {"name": "compiler", "should_match": false, "event": [{"field": "ParentImage", "value": "C:\\Windows\\System32\\inetsrv\\w3wp.exe"}, {"field": "ParentCommandLine", "value": "w3wp.exe -ap \"ExampleApp\""}, {"field": "Image", "value": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe"}]}
  ],
  "falsepositives": ["Administrators who debug the application"],
  "confidence": "high",
  "required_telemetry": [{"log_source": "Sysmon", "event_or_channel": "Event ID 1", "required_fields": ["ParentImage"], "availability": "available"}],
  "known_evasions": ["Running code inside the worker process"],
  "limitations": ["Does not see the exploit request"],
  "tuning": [{"source": "Debugging", "guidance": "Exclude the administration hosts"}],
  "validation_steps": ["Start cmd.exe from a test page"]
 }]
}`

func TestWriteRulesReturnsRulesAsABriefHoldsThem(t *testing.T) {
	var prompt string
	client := referenceTestLLM{respond: func(_ context.Context, p, system string, schema *llm.Schema, out any) error {
		prompt = p
		return llm.DecodeStructured(writtenRuleAnswer, out)
	}}
	item := scraper.RawItem{Title: "ExampleApp exploited", URL: "https://example.com/a", Content: strings.Repeat("Background. ", 2000) + "The worker process started cmd.exe."}
	rules, _, err := NewBriefAssembler(client).WriteRules(context.Background(), item, &ExtractionResult{CVEs: []string{"CVE-2026-1234"}}, "high")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ExampleApp exploited", "The worker process started cmd.exe.", "CVE-2026-1234", "high"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("the request lacks %q", want)
		}
	}
	got, err := yaml.Marshal(map[string]any{"rules": rules})
	if err != nil {
		t.Fatal(err)
	}
	var brief struct {
		Rules []struct {
			Title     string
			LogSource map[string]string
			Detection map[string]any
			Level     string
			Handoff   struct {
				DetectionConfidence string           `yaml:"detection_confidence"`
				RequiredTelemetry   []map[string]any `yaml:"required_telemetry"`
				Validation          struct{ Status string }
				KnownEvasions       []string `yaml:"known_evasions"`
			}
		}
	}
	if err := yaml.Unmarshal(got, &brief); err != nil {
		t.Fatal(err)
	}
	if len(brief.Rules) != 1 {
		t.Fatalf("rules = %s", got)
	}
	r := brief.Rules[0]
	if r.LogSource["category"] != "process_creation" || r.LogSource["product"] != "windows" || r.Level != "high" || r.Handoff.DetectionConfidence != "high" || r.Handoff.Validation.Status != "test_defined" || len(r.Handoff.RequiredTelemetry) != 1 || len(r.Handoff.KnownEvasions) != 1 {
		t.Errorf("rule = %s", got)
	}
	if strings.Contains(string(got), "source_quote") || strings.Contains(string(got), "behavior") {
		t.Errorf("working notes of the model reached the brief:\n%s", got)
	}
	if problems, _ := sigma.CheckDetection(r.Detection); len(problems) > 0 {
		t.Errorf("detection: %v", problems)
	}
	rule := rules[0].(map[string]any)
	if failed := failedRuleTests(rule); len(failed) > 0 {
		t.Errorf("failed tests: %v", failed)
	}
	// The events are really run: a condition that excludes the shell fails.
	rule["detection"].(map[string]any)["condition"] = "parent and not shell"
	if failed := strings.Join(failedRuleTests(rule), "\n"); !strings.Contains(failed, `positive test "shell"`) || !strings.Contains(failed, `negative test "compiler"`) {
		t.Errorf("failed tests of the broken rule: %v", failed)
	}
}

// Failure cases: a rule that cannot be written as Sigma costs the report its
// other rules; a rule without a real test of either kind goes out unproven; so
// does a keyword rule, whose events are raw lines without a field.
func TestOnlyTestedRulesAreTaken(t *testing.T) {
	event := func(field, value string) []any { return []any{map[string]any{"field": field, "value": value}} }
	test := func(match bool, event []any) any {
		return map[string]any{"name": "t", "should_match": match, "event": event}
	}
	rule := func(title, condition string, matches, tests []any) map[string]any {
		return map[string]any{"title": title, "category": "process_creation", "product": "windows", "matches": matches, "condition": condition, "tests": tests, "level": "high", "confidence": "high"}
	}
	match := func(field, value string) any {
		return map[string]any{"selection": "selection", "field": field, "modifier": "contains", "values": []any{value}}
	}
	shell := []any{match("CommandLine", "cmd.exe /c")}
	good := rule("good", "selection", shell, []any{test(true, event("CommandLine", "cmd.exe /c whoami")), test(false, event("CommandLine", "cmd.exe"))})
	noSigma := rule("no Sigma", "selection | count() by User > 5", append(shell, match("CommandLine", "whoami")), good["tests"].([]any))
	onlyPositive := rule("only positive", "selection", shell, []any{test(true, event("CommandLine", "cmd.exe /c whoami"))})
	noEvent := rule("no event", "selection", shell, []any{test(true, event("CommandLine", "cmd.exe /c whoami")), test(false, nil)})
	for name, tc := range map[string]struct {
		rules []any
		kept  string
		fails bool
	}{
		"all good":                 {[]any{good}, "good", false},
		"one cannot be written":    {[]any{noSigma, good}, "good", false},
		"one has half its tests":   {[]any{good, onlyPositive, noEvent}, "good", false},
		"none is left":             {[]any{noSigma}, "", true},
		"the report deserves none": {nil, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{"behaviors": []any{}, "rules": tc.rules})
			client := referenceTestLLM{respond: func(_ context.Context, _, _ string, _ *llm.Schema, out any) error {
				return llm.DecodeStructured(string(raw), out)
			}}
			rules, notes, err := NewBriefAssembler(client).WriteRules(context.Background(), scraper.RawItem{}, nil, "high")
			var kept []string
			for _, r := range rules {
				kept = append(kept, r.(map[string]any)["title"].(string))
			}
			if (err != nil) != tc.fails || strings.Join(kept, ",") != tc.kept || err == nil && len(notes) != len(tc.rules)-len(kept) {
				t.Errorf("kept %v, notes %q, error %v", kept, notes, err)
			}
		})
	}
	t.Run("keyword rule", func(t *testing.T) {
		keyword := map[string]any{"selection": "keywords", "field": "", "values": []any{"evil-string"}}
		raw, _ := json.Marshal(map[string]any{"behaviors": []any{}, "rules": []any{rule("keyword", "keywords", []any{keyword}, []any{test(true, event("", "nothing of it")), test(false, event("", "an evil-string here"))})}})
		client := referenceTestLLM{respond: func(_ context.Context, _, _ string, _ *llm.Schema, out any) error {
			return llm.DecodeStructured(string(raw), out)
		}}
		rules, _, err := NewBriefAssembler(client).WriteRules(context.Background(), scraper.RawItem{}, nil, "high")
		if err != nil || len(rules) != 1 {
			t.Fatalf("%d rules, %v", len(rules), err)
		}
		if problems, _ := ruleProblems(rules[0].(map[string]any)); len(problems) != 2 {
			t.Errorf("problems = %q, want both tests", problems)
		}
	})
}

// Cloud Storage imports a batch request only when it is nested at most 15 deep.
func TestRuleRequestFitsABatch(t *testing.T) {
	var depth func(v any) int
	depth = func(v any) int {
		deepest := 0
		switch x := v.(type) {
		case map[string]any:
			for _, c := range x {
				deepest = max(deepest, depth(c))
			}
			return deepest + 1
		case []any:
			for _, c := range x {
				deepest = max(deepest, depth(c))
			}
		}
		return deepest
	}
	raw, _ := json.Marshal(map[string]any{"request": map[string]any{"generationConfig": map[string]any{"responseSchema": writtenRulesSchema}}})
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if got := depth(v); got > 15 {
		t.Errorf("request is nested %d deep", got)
	}
}
