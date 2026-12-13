package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	sigmaparser "github.com/craftedsignal/sigma-parser"
	"gopkg.in/yaml.v3"
)

// The original source requires a privilege check AND one assembly-loading
// predicate. A list under ScriptBlockText|contains is OR in Sigma.
// Source: splunk/security_content@619baa86,
// detections/endpoint/powershell_execution_using_isinrole_method.yml.
func isInRoleDetection() generatedDetection {
	return generatedDetection{Selections: []generatedSelection{{Name: "selection", Fields: []generatedMatch{
		{Field: "EventCode", Values: []string{"4104"}},
		{Field: "ScriptBlockText", Modifier: "contains", Values: []string{".IsInRole([Security.Principal.WindowsBuiltInRole]::"}},
		{Field: "ScriptBlockText", Modifier: "contains", Values: []string{
			".LoadFile", ".LoadFrom", ".LoadModule", ".LoadWithPartialName",
			".ReflectionOnlyLoad", ".UnsafeLoadFrom", "Assembly.Load", "Reflection.Assembly",
		}},
	}}}, Condition: "selection"}
}

func detectionMatches(t *testing.T, detection map[string]any, event map[string]any) bool {
	t.Helper()
	raw, err := yaml.Marshal(map[string]any{"detection": detection})
	if err != nil {
		t.Fatal(err)
	}
	parsed := sigmaparser.ExtractConditions(string(raw))
	if len(parsed.Errors) != 0 || parsed.Expression == nil {
		t.Fatalf("invalid detection: %v", parsed.Errors)
	}
	var matches func(*sigmaparser.Expression) bool
	matches = func(e *sigmaparser.Expression) bool {
		switch e.Kind {
		case sigmaparser.ExpressionCondition:
			c := e.Condition
			value := strings.ToLower(fmt.Sprint(event[c.Field]))
			var match bool
			for _, alternative := range append([]string{c.Value}, c.Alternatives...) {
				want := strings.ToLower(alternative)
				switch c.Operator {
				case "=":
					match = match || value == want
				case "contains":
					match = match || strings.Contains(value, want)
				default:
					t.Fatalf("unexpected test operator %q", c.Operator)
				}
			}
			return match
		case sigmaparser.ExpressionAnd:
			for _, child := range e.Children {
				if !matches(child) {
					return false
				}
			}
			return true
		case sigmaparser.ExpressionOr:
			for _, child := range e.Children {
				if matches(child) {
					return true
				}
			}
			return false
		case sigmaparser.ExpressionNot:
			return !matches(e.Children[0])
		default:
			t.Fatalf("unexpected test expression %q", e.Kind)
			return false
		}
	}
	return matches(parsed.Expression)
}

func assertIsInRoleSemantics(t *testing.T, detection map[string]any) {
	t.Helper()
	role := ".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"
	for _, tc := range []struct {
		name, text string
		code       int
		want       bool
	}{
		{"both predicates", role + " [Reflection.Assembly]::LoadFrom('example.dll')", 4104, true},
		{"role alone", role, 4104, false},
		{"assembly alone", "[Reflection.Assembly]::LoadFrom('example.dll')", 4104, false},
		{"wrong event", role + " [Reflection.Assembly]::LoadFrom('example.dll')", 4103, false},
		{"unrelated script", "Write-Host 'example'", 4104, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := detectionMatches(t, detection, map[string]any{"EventCode": tc.code, "ScriptBlockText": tc.text}); got != tc.want {
				t.Errorf("match = %t, want %t; detection=%#v", got, tc.want, detection)
			}
		})
	}
	for _, assembly := range isInRoleDetection().Selections[0].Fields[2].Values {
		if !detectionMatches(t, detection, map[string]any{"EventCode": 4104, "ScriptBlockText": role + " " + assembly}) {
			t.Errorf("source-supported assembly alternative %q was lost", assembly)
		}
	}
}

func TestDetectionRebuildPreservesRepeatedFieldConjunction(t *testing.T) {
	detection, err := isInRoleDetection().rebuild()
	if err != nil {
		t.Fatal(err)
	}
	assertIsInRoleSemantics(t, detection)
}

const invalidIsInRoleBrief = `rules:
  - title: IsInRole
    logsource: {category: powershell_script_block, product: windows}
    detection:
      selection:
        ScriptBlockText|invalid: IsInRole
      condition: selection
`

func TestRuleRepairPreservesRepeatedFieldConjunction(t *testing.T) {
	reply, err := json.Marshal(isInRoleDetection())
	if err != nil {
		t.Fatal(err)
	}
	client := &scriptedLLM{replies: []string{string(reply)}}
	repaired, _, err := NewBriefAssembler(client).RepairRules(context.Background(), invalidIsInRoleBrief)
	if err != nil {
		t.Fatal(err)
	}
	if len(client.prompts) != 1 {
		t.Fatalf("repair calls = %d, want 1", len(client.prompts))
	}
	assertIsInRoleSemantics(t, ruleDetections(t, repaired)["IsInRole"])
}

func TestDetectionRebuildPreservesBooleanGrouping(t *testing.T) {
	for _, condition := range []string{"selection", "all of selection*", "1 of them"} {
		t.Run(condition, func(t *testing.T) {
			d := isInRoleDetection()
			d.Condition = condition
			detection, err := d.rebuild()
			if err != nil {
				t.Fatal(err)
			}
			assertIsInRoleSemantics(t, detection)
		})
	}
	t.Run("negation covers the entire original selection", func(t *testing.T) {
		d := isInRoleDetection()
		d.Condition = "not selection"
		detection, err := d.rebuild()
		if err != nil {
			t.Fatal(err)
		}
		role := ".IsInRole([Security.Principal.WindowsBuiltInRole]::"
		for _, tc := range []struct {
			text string
			want bool
		}{{role, true}, {"Assembly.Load", true}, {role + " Assembly.Load", false}} {
			if got := detectionMatches(t, detection, map[string]any{"EventCode": 4104, "ScriptBlockText": tc.text}); got != tc.want {
				t.Errorf("negated match for %q = %t, want %t", tc.text, got, tc.want)
			}
		}
	})
	t.Run("helper names cannot overwrite authored selections", func(t *testing.T) {
		d := isInRoleDetection()
		d.Selections = append(d.Selections, generatedSelection{Name: "_craftedsignal_and_1", Fields: []generatedMatch{{Field: "EventCode", Values: []string{"9999"}}}})
		detection, err := d.rebuild()
		if err != nil {
			t.Fatal(err)
		}
		if detection["_craftedsignal_and_1"].(map[string]any)["EventCode"] != int64(9999) {
			t.Fatal("an authored selection was overwritten")
		}
		assertIsInRoleSemantics(t, detection)
	})
	t.Run("OR alternative does not inherit another selection's predicates", func(t *testing.T) {
		d := isInRoleDetection()
		d.Condition = "selection or fallback"
		d.Selections = append(d.Selections, generatedSelection{Name: "fallback", Fields: []generatedMatch{{Field: "EventCode", Values: []string{"9999"}}}})
		detection, err := d.rebuild()
		if err != nil {
			t.Fatal(err)
		}
		if !detectionMatches(t, detection, map[string]any{"EventCode": 9999, "ScriptBlockText": "unrelated"}) {
			t.Fatal("OR fallback was incorrectly constrained by the role or assembly predicate")
		}
		assertIsInRoleSemantics(t, detection)
	})
}

func TestDetectionRebuildRejectsUnboundRepeatedPredicates(t *testing.T) {
	for _, condition := range []string{"", "selection and missing", "selection | count() > 5", "2 of them"} {
		t.Run(condition, func(t *testing.T) {
			d := isInRoleDetection()
			d.Condition = condition
			if condition == "2 of them" {
				d.Selections = append(d.Selections,
					generatedSelection{Name: "second", Fields: []generatedMatch{{Field: "EventCode", Values: []string{"4103"}}}},
					generatedSelection{Name: "third", Fields: []generatedMatch{{Field: "EventCode", Values: []string{"4102"}}}})
			}
			if detection, err := d.rebuild(); err == nil || detection != nil {
				t.Fatalf("ambiguous rebinding was accepted: %#v, %v", detection, err)
			}
		})
	}
}

func TestRuleRepairRechecksAmbiguousPredicateGrouping(t *testing.T) {
	bad := isInRoleDetection()
	bad.Condition = "2 of them"
	bad.Selections = append(bad.Selections,
		generatedSelection{Name: "second", Fields: []generatedMatch{{Field: "EventCode", Values: []string{"4103"}}}},
		generatedSelection{Name: "third", Fields: []generatedMatch{{Field: "EventCode", Values: []string{"4102"}}}})
	first, err := json.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	second, err := json.Marshal(isInRoleDetection())
	if err != nil {
		t.Fatal(err)
	}
	client := &scriptedLLM{replies: []string{string(first), string(second)}}
	repaired, _, err := NewBriefAssembler(client).RepairRules(context.Background(), invalidIsInRoleBrief)
	if err != nil {
		t.Fatal(err)
	}
	if len(client.prompts) != 2 || !strings.Contains(client.prompts[1], "explicit Boolean selection groups") {
		t.Fatalf("ambiguous grouping did not reach bounded repair feedback: %q", client.prompts)
	}
	assertIsInRoleSemantics(t, ruleDetections(t, repaired)["IsInRole"])
}
