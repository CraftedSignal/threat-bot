package pipeline

import (
	"context"
	"errors"

	"github.com/craftedsignal/threat-bot/internal/llm"
)

// pathRule is the rule model of a test that is not about rules. It always
// writes the same one, which makes the brief worth publishing. A test can
// replace what the rule matches, and say who answers when it is repaired.
type pathRule struct {
	matches []writtenMatch
	repair  llm.Client
}

var errOnlyRules = errors.New("the rule model was asked for something other than rules")

func (pathRule) Generate(context.Context, string, string) (string, error) { return "", errOnlyRules }

func (pathRule) GenerateJSON(context.Context, string, string, any) error { return errOnlyRules }

func (r pathRule) GenerateStructured(ctx context.Context, prompt, system string, schema *llm.Schema, out any) error {
	answer, ok := out.(*writtenRules)
	if !ok {
		if r.repair == nil {
			return errOnlyRules
		}
		return r.repair.GenerateStructured(ctx, prompt, system, schema, out)
	}
	matches := r.matches
	if matches == nil {
		matches = []writtenMatch{{Selection: "selection", Field: "Image", Modifier: "endswith", Values: []string{`\Windows\System32\cmd.exe`}}}
	}
	var event []generatedTestField
	for _, m := range matches {
		event = append(event, generatedTestField{Field: m.Field, Value: m.Values[0]})
	}
	answer.Rules = []writtenRule{{
		Title: "Detect Windows Binary", Description: "Detects the binary path.", Level: "medium",
		Category: "process_creation", Product: "windows", Condition: "selection", Matches: matches,
		Tests: []writtenTest{{Name: "named", ShouldMatch: true, Event: event}, {Name: "other", Event: []generatedTestField{{Field: "Image", Value: `C:\other.exe`}}}},
	}}
	return nil
}
