package pipeline

import (
	"fmt"
	"strings"

	sigmaparser "github.com/craftedsignal/sigma-parser"
	"gopkg.in/yaml.v3"
)

// rebindSigmaCondition preserves a selection's Boolean meaning when repeated
// field predicates require separate Sigma selections. Parse the ORIGINAL set
// of names first, so wildcard/"them" quantifiers never count added helpers.
// The existing Sigma parser supplies the condition tree; this is not another
// condition lexer or parser.
func rebindSigmaCondition(condition string, bindings map[string][]string) (string, error) {
	const referenceField = "_craftedsignal_selection_reference"
	detection := map[string]any{"condition": condition}
	for name := range bindings {
		detection[name] = map[string]any{referenceField: name}
	}
	raw, err := yaml.Marshal(map[string]any{"detection": detection})
	if err != nil {
		return "", err
	}
	parsed := sigmaparser.ExtractConditions(string(raw))
	if len(parsed.Errors) > 0 {
		return "", fmt.Errorf("binding repeated Sigma fields: %s", strings.Join(parsed.Errors, "; "))
	}
	if len(parsed.Commands) > 0 || len(parsed.GroupByFields) > 0 {
		return "", fmt.Errorf("repeated Sigma fields require an explicit Boolean condition without aggregation")
	}
	var render func(*sigmaparser.Expression) (string, error)
	render = func(e *sigmaparser.Expression) (string, error) {
		if e == nil {
			return "", fmt.Errorf("missing Sigma condition expression")
		}
		switch e.Kind {
		case sigmaparser.ExpressionCondition:
			c := e.Condition
			if c == nil || c.Field != referenceField || c.Operator != "=" || len(bindings[c.Value]) == 0 {
				return "", fmt.Errorf("unrecognized Sigma selection reference")
			}
			return "(" + strings.Join(bindings[c.Value], " and ") + ")", nil
		case sigmaparser.ExpressionAnd, sigmaparser.ExpressionOr, sigmaparser.ExpressionNot:
			parts := make([]string, 0, len(e.Children))
			for _, child := range e.Children {
				part, err := render(child)
				if err != nil {
					return "", err
				}
				parts = append(parts, part)
			}
			if e.Kind == sigmaparser.ExpressionNot && len(parts) == 1 {
				return "not (" + parts[0] + ")", nil
			}
			if e.Kind != sigmaparser.ExpressionNot && len(parts) > 0 {
				return "(" + strings.Join(parts, " "+string(e.Kind)+" ") + ")", nil
			}
		}
		// N-of thresholds count selections, not predicates. Expanding one
		// selection must never silently change that count. Ask the existing
		// bounded repair path for explicit Boolean groups instead.
		return "", fmt.Errorf("repeated Sigma fields require explicit Boolean selection groups, not %q", e.Kind)
	}
	return render(parsed.Expression)
}
