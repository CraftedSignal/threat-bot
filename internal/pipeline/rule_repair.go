package pipeline

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/sigma"
	"gopkg.in/yaml.v3"
)

// maxRuleRepairs bounds the LLM calls spent fixing one Sigma rule.
const maxRuleRepairs = 2

const ruleRepairSystemPrompt = `You fix Sigma detection rules. A Sigma parser found problems in them: errors make a rule invalid, warnings mark a rule that likely does not match what it means to. Or the rule fails its own tests: a positive test holds an event the rule must match, a negative test one it must not match. You get one rule and its problems. Reply with the corrected detection block in the structured form the response schema defines: the named selections (each a list of field, modifier and values) and the condition, plus timeframe when the rule counts events. The rule is shown in Sigma YAML: a key such as CommandLine|contains with its value(s) is one match with field CommandLine, modifier contains and those values; a key without a modifier has no modifier. Keep the rule's intent, selection names and field names; change only what the problems require. When a test fails, correct the condition so that it describes the behavior; never fit it to the exact values of a test.

` + sigmaSyntax

const ruleRepairPrompt = `Rule:
%s
Problems:
%s`

// repairContext is the part of a rule the LLM sees when repairing it.
type repairContext struct {
	Title       any `yaml:"title,omitempty"`
	Description any `yaml:"description,omitempty"`
	LogSource   any `yaml:"logsource,omitempty"`
	Detection   any `yaml:"detection,omitempty"`
	Tests       any `yaml:"tests,omitempty"`
}

// RepairRules asks the LLM to fix each rule in the brief that sigma-parser
// rejects or warns about, or that fails its own tests, feeding back the
// findings until the rule is clean or maxRuleRepairs attempts are spent. A
// repair replaces the rule when it is clean, or when it makes a faulty rule
// usable. A rule that keeps failing its tests is dropped. Any other stays as
// written, and validation decides.
func (a *BriefAssembler) RepairRules(ctx context.Context, briefYAML string) (string, []string, error) {
	var brief map[string]any
	if err := yaml.Unmarshal([]byte(briefYAML), &brief); err != nil {
		return briefYAML, nil, nil
	}
	rules, _ := brief["rules"].([]any)
	var notes []string
	var kept []any
	repaired := false
	for ordinal, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok {
			kept = append(kept, item)
			continue
		}
		detection, _ := rule["detection"].(map[string]any)
		// Alias modifiers (Field|regex) are rewritten deterministically; no
		// LLM call is needed for them.
		if sigma.NormalizeModifierAliases(detection) {
			repaired = true
			notes = append(notes, fmt.Sprintf("rule %q: normalized Sigma modifier aliases", rule["title"]))
		}
		problems, warnings := ruleProblems(rule)
		if len(problems)+len(warnings) == 0 {
			kept = append(kept, rule)
			continue
		}
		title, _ := rule["title"].(string)
		// The parent candidate owns a durable reservation. The exact initial
		// brief and ordinal distinguish equal-looking rules within that attempt.
		repairCtx := llm.WithBatchScope(ctx, fmt.Sprintf("rules:%x:%d", sha256.Sum256([]byte(briefYAML)), ordinal))
		fixed, attempts, fixedProblems, fixedWarnings, err := a.repairDetection(repairCtx, rule, append(problems, warnings...))
		if err != nil {
			return briefYAML, notes, err
		}
		switch {
		case fixed != nil && len(fixedProblems) == 0 && (len(fixedWarnings) == 0 || len(problems) > 0):
			rule["detection"] = fixed
			repaired = true
			note := fmt.Sprintf("rule %q: repaired Sigma in %d attempt(s)", title, attempts)
			if len(fixedWarnings) > 0 {
				note += "; still warns: " + strings.Join(fixedWarnings, "; ")
			}
			notes = append(notes, note)
		case len(failedRuleTests(rule)) > 0:
			repaired = true
			notes = append(notes, fmt.Sprintf("rule %q: dropped; it fails its own tests after %d repair attempt(s): %s", title, attempts, strings.Join(problems, "; ")))
			continue
		case len(problems) > 0:
			notes = append(notes, fmt.Sprintf("rule %q: still invalid Sigma after %d repair attempt(s): %s", title, attempts, strings.Join(append(fixedProblems, fixedWarnings...), "; ")))
		default:
			notes = append(notes, fmt.Sprintf("rule %q: kept as written; still warns after %d repair attempt(s): %s", title, attempts, strings.Join(warnings, "; ")))
		}
		kept = append(kept, rule)
	}
	if !repaired {
		return briefYAML, notes, nil
	}
	if brief["rules"] = kept; len(kept) == 0 {
		delete(brief, "rules")
	}
	out, err := yaml.Marshal(brief)
	if err != nil {
		return briefYAML, append(notes, fmt.Sprintf("re-encoding repaired brief: %v", err)), nil
	}
	return string(out), notes, nil
}

// repairDetection asks the LLM for a corrected detection block, feeding each
// attempt's problems into the next. It returns the last detection the LLM
// gave, the attempts made, and that detection's remaining errors and
// warnings. A failed request costs an attempt; the next one asks the same.
func (a *BriefAssembler) repairDetection(ctx context.Context, rule map[string]any, findings []string) (map[string]any, int, []string, []string, error) {
	current := maps.Clone(rule)
	var detection map[string]any
	var problems, warnings, failures []string
	attempts := 0
	for attempts < maxRuleRepairs && len(findings) > 0 {
		attempts++
		ruleYAML, err := yaml.Marshal(repairContext{
			Title:       current["title"],
			Description: current["description"],
			LogSource:   current["logsource"],
			Detection:   current["detection"],
			Tests:       current["tests"],
		})
		if err != nil {
			return nil, attempts, []string{fmt.Sprintf("encoding rule for repair: %v", err)}, nil, nil
		}
		var reply generatedDetection
		attemptCtx := llm.WithBatchScope(ctx, fmt.Sprintf("attempt:%d", attempts))
		err = a.client.GenerateStructured(a.thinking(attemptCtx), fmt.Sprintf(ruleRepairPrompt, ruleYAML, "- "+strings.Join(findings, "\n- ")), ruleRepairSystemPrompt, detectionResponseSchema, &reply)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
				return detection, attempts, problems, warnings, ctxErr
			}
			var pending *llm.PendingBatchError
			if errors.As(err, &pending) || errors.Is(err, paidadmission.ErrDeferred) {
				return detection, attempts, problems, warnings, err
			}
			var finish *llm.FinishReasonError
			var output *llm.OutputError
			if errors.As(err, &finish) || errors.As(err, &output) {
				findings = []string{fmt.Sprintf("the previous reply was not a usable detection block: %v", err)}
				continue
			}
			failures = append(failures, fmt.Sprintf("repair call failed: %v", err))
			continue
		}
		next, rebuildErr := reply.rebuild()
		if rebuildErr != nil {
			findings = []string{fmt.Sprintf("the previous reply was not a usable detection block: %v", rebuildErr)}
			continue
		}
		if len(next) == 0 {
			findings = []string{"the previous reply was not a usable detection block: it had no selections or condition"}
			continue
		}
		sigma.NormalizeModifierAliases(next)
		detection = next
		current["detection"] = next
		problems, warnings = ruleProblems(current)
		findings = append(append([]string(nil), problems...), warnings...)
	}
	if detection == nil {
		return nil, attempts, append(findings, failures...), nil, nil
	}
	return detection, attempts, problems, append(warnings, failures...), nil
}
