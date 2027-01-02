package sigma

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	sigmaparser "github.com/craftedsignal/sigma-parser"
	"gopkg.in/yaml.v3"
)

// Result is the outcome of running a rule against one event. Undecided means
// the outcome depends on something Sigma leaves to the product that runs the
// rule, such as a placeholder or a regular expression Go cannot compile; it is
// never a finding.
type Result int8

const (
	NoMatch Result = iota
	Undecided
	Match
)

func (r Result) String() string {
	return [...]string{"no match", "undecided", "match"}[r]
}

func (r Result) not() Result { return Match - r }

// TestCase is one of a rule's own test cases: a name and its sample events.
type TestCase struct {
	Name   string
	Events []map[string]any
}

// MatchEvent runs a detection block against one event. A rule that counts
// events is matched on its selections alone. An invalid block is Undecided.
func MatchEvent(detection map[string]any, event map[string]any) Result {
	rule := parseDetection(detection)
	if rule == nil {
		return Undecided
	}
	return evaluate(rule.Expression, event)
}

// FailedTests runs a rule against its own test cases and says what is wrong:
// a positive case none of whose events match, or a negative case with an event
// that does. A rule that counts events needs several to fire, so its negative
// cases prove nothing here and are left out. Undecided outcomes and rules that
// are not valid Sigma, which CheckDetection reports, are no findings.
func FailedTests(detection map[string]any, positive, negative []TestCase) []string {
	rule := parseDetection(detection)
	if rule == nil {
		return nil
	}
	var findings []string
	for _, test := range positive {
		var closest []string
		missed := len(test.Events) > 0
		for _, event := range test.Events {
			if evaluate(rule.Expression, event) != NoMatch {
				missed = false
				break
			}
			if reasons := explain(rule.Expression, event, false); closest == nil || len(reasons) < len(closest) {
				closest = reasons
			}
		}
		if missed {
			findings = append(findings, fmt.Sprintf("positive test %q does not match the rule: %s", test.Name, joinReasons(closest)))
		}
	}
	if len(rule.Commands) > 0 {
		return findings
	}
	for _, test := range negative {
		for i, event := range test.Events {
			if evaluate(rule.Expression, event) == Match {
				findings = append(findings, fmt.Sprintf("negative test %q matches the rule (event %d)", test.Name, i+1))
				break
			}
		}
	}
	return findings
}

func parseDetection(detection map[string]any) *sigmaparser.ParseResult {
	doc, err := yaml.Marshal(map[string]any{"detection": detection})
	if err != nil {
		return nil
	}
	rule := sigmaparser.ExtractConditions(string(doc))
	if len(rule.Errors) > 0 || rule.Expression == nil || rule.ExpressionIncomplete {
		return nil
	}
	return rule
}

func evaluate(e *sigmaparser.Expression, event map[string]any) Result {
	switch e.Kind {
	case sigmaparser.ExpressionCondition:
		return evaluateCondition(e.Condition, event)
	case sigmaparser.ExpressionNot:
		return evaluate(e.Children[0], event).not()
	case sigmaparser.ExpressionAnd:
		result := Match
		for _, child := range e.Children {
			result = min(result, evaluate(child, event))
		}
		return result
	case sigmaparser.ExpressionOr:
		result := NoMatch
		for _, child := range e.Children {
			result = max(result, evaluate(child, event))
		}
		return result
	case sigmaparser.ExpressionThreshold:
		matched, undecided := 0, 0
		for _, child := range e.Children {
			switch evaluate(child, event) {
			case Match:
				matched++
			case Undecided:
				undecided++
			}
		}
		switch {
		case matched >= e.Threshold:
			return Match
		case matched+undecided >= e.Threshold:
			return Undecided
		}
		return NoMatch
	}
	return Undecided
}

func evaluateCondition(c *sigmaparser.Condition, event map[string]any) Result {
	result := matchCondition(c, event)
	if c.Negated {
		return result.not()
	}
	return result
}

func matchCondition(c *sigmaparser.Condition, event map[string]any) Result {
	if c.RequiresExpansion || c.DatePart != "" || c.BinaryValue != nil {
		return Undecided
	}
	if c.Field == "" {
		return matchKeyword(c, event)
	}
	value, present := lookup(event, c.Field)
	if c.Operator == "exists" {
		if c.NullTest && present && value == "" {
			// Products disagree on whether empty text is null.
			return Undecided
		}
		return decided(present == (c.Value == "true"))
	}
	if !present {
		if c.Operator == "=" && c.Value == "" && len(c.Alternatives) == 0 && c.ValueReference == "" {
			// Products disagree on whether a missing field is empty text.
			return Undecided
		}
		return NoMatch
	}
	want := *c
	if c.ValueReference != "" {
		other, ok := lookup(event, c.ValueReference)
		if !ok {
			return NoMatch
		}
		want.Value, want.Alternatives = fmt.Sprint(other), nil
	}
	match, err := valueMatcher(&want)
	if err != nil {
		return Undecided
	}
	result := NoMatch
	for _, v := range listOf(value) {
		result = max(result, match(v))
	}
	return result
}

// matchKeyword searches every value of the event, as a log product searches
// the raw event.
func matchKeyword(c *sigmaparser.Condition, event map[string]any) Result {
	match, err := valueMatcher(c)
	if err != nil {
		return Undecided
	}
	result := NoMatch
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for _, child := range v {
				walk(child)
			}
		case []any:
			for _, child := range v {
				walk(child)
			}
		case nil:
		default:
			result = max(result, match(v))
		}
	}
	walk(event)
	return result
}

// valueMatcher returns how one event value is compared with a condition. An
// error means this engine cannot run the comparison.
func valueMatcher(c *sigmaparser.Condition) (func(any) Result, error) {
	wanted := c.Alternatives
	if len(wanted) == 0 {
		wanted = []string{c.Value}
	}
	switch c.Operator {
	case "matches":
		return regexpMatcher(c, wanted)
	case "cidrmatch":
		prefixes := make([]netip.Prefix, len(wanted))
		for i, text := range wanted {
			prefix, err := netip.ParsePrefix(text)
			if err != nil {
				return nil, err
			}
			prefixes[i] = prefix
		}
		return func(v any) Result {
			addr, err := netip.ParseAddr(strings.TrimSpace(fmt.Sprint(v)))
			if err != nil {
				return NoMatch
			}
			for _, prefix := range prefixes {
				if prefix.Contains(addr.Unmap()) {
					return Match
				}
			}
			return NoMatch
		}, nil
	case ">", ">=", "<", "<=":
		limit, err := strconv.ParseFloat(c.Value, 64)
		if err != nil {
			return nil, err
		}
		return func(v any) Result {
			n, err := strconv.ParseFloat(strings.TrimSpace(fmt.Sprint(v)), 64)
			if err != nil {
				return Undecided
			}
			return decided(c.Operator == ">" && n > limit || c.Operator == ">=" && n >= limit ||
				c.Operator == "<" && n < limit || c.Operator == "<=" && n <= limit)
		}, nil
	}
	compare, ok := map[string]func(s, want string) bool{
		"=":          func(s, want string) bool { return s == want },
		"contains":   strings.Contains,
		"keyword":    strings.Contains,
		"startswith": strings.HasPrefix,
		"endswith":   strings.HasSuffix,
	}[c.Operator]
	if !ok {
		return nil, fmt.Errorf("unknown operator %q", c.Operator)
	}
	return func(v any) Result {
		if _, isMap := v.(map[string]any); isMap {
			return NoMatch
		}
		text := fmt.Sprint(v)
		for _, want := range wanted {
			if !c.CaseSensitive {
				text, want = strings.ToLower(text), strings.ToLower(want)
			}
			if compare(text, want) {
				return Match
			}
		}
		return NoMatch
	}, nil
}

func regexpMatcher(c *sigmaparser.Condition, wanted []string) (func(any) Result, error) {
	flags := ""
	if !c.CaseSensitive {
		flags += "i"
	}
	if c.Multiline {
		flags += "m"
	}
	if c.DotAll {
		flags += "s"
	}
	if flags != "" {
		flags = "(?" + flags + ")"
	}
	if c.WildcardValue != nil {
		var pattern strings.Builder
		for _, token := range c.WildcardValue.Tokens {
			switch token.Kind {
			case "star":
				pattern.WriteString(".*")
			case "any":
				pattern.WriteString(".")
			default:
				pattern.WriteString(regexp.QuoteMeta(token.Value))
			}
		}
		wanted = []string{"^(?:" + pattern.String() + ")$"}
	}
	patterns := make([]*regexp.Regexp, len(wanted))
	for i, text := range wanted {
		pattern, err := regexp.Compile(flags + text)
		if err != nil {
			return nil, err
		}
		patterns[i] = pattern
	}
	return func(v any) Result {
		text := fmt.Sprint(v)
		for _, pattern := range patterns {
			if pattern.MatchString(text) {
				return Match
			}
		}
		return NoMatch
	}, nil
}

func decided(match bool) Result {
	if match {
		return Match
	}
	return NoMatch
}

// lookup finds a field by its exact name, or by its path in a nested event. A
// null value is a missing field.
func lookup(event map[string]any, field string) (any, bool) {
	if value, ok := event[field]; ok {
		return value, value != nil
	}
	for i := range field {
		if field[i] != '.' {
			continue
		}
		if child, ok := event[field[:i]].(map[string]any); ok {
			if value, found := lookup(child, field[i+1:]); found {
				return value, true
			}
		}
	}
	return nil, false
}

func listOf(value any) []any {
	if list, ok := value.([]any); ok {
		return list
	}
	return []any{value}
}

// explain lists the conditions that keep an event from matching, or that make
// it match when negated is set: what a rule author has to look at.
func explain(e *sigmaparser.Expression, event map[string]any, negated bool) []string {
	result := evaluate(e, event)
	if (result == NoMatch) == negated || result == Undecided {
		return nil
	}
	switch e.Kind {
	case sigmaparser.ExpressionCondition:
		return []string{explainCondition(e.Condition, event, negated)}
	case sigmaparser.ExpressionNot:
		return explain(e.Children[0], event, !negated)
	}
	var reasons []string
	for _, child := range e.Children {
		reasons = append(reasons, explain(child, event, negated)...)
	}
	return reasons
}

var operatorNames = map[string]string{
	"=": "equals", "matches": "matches the pattern", "cidrmatch": "is in the network",
	"keyword": "contains", "exists": "exists:",
}

func explainCondition(c *sigmaparser.Condition, event map[string]any, met bool) string {
	field := c.Field
	if field == "" {
		field = "any field"
	}
	operator := c.Operator
	if name, ok := operatorNames[operator]; ok {
		operator = name
	}
	values := c.Alternatives
	if len(values) == 0 {
		values = []string{c.Value}
	}
	quoted := make([]string, 0, maxShownValues+1)
	for i, value := range values {
		if i == maxShownValues {
			quoted = append(quoted, fmt.Sprintf("%d more", len(values)-i))
			break
		}
		quoted = append(quoted, strconv.Quote(shorten(value)))
	}
	condition := fmt.Sprintf("%s %s %s", field, operator, strings.Join(quoted, " or "))
	if met != c.Negated {
		return condition + " is met, which the condition excludes"
	}
	condition += " is not met"
	if c.Field == "" {
		return condition
	}
	value, present := lookup(event, c.Field)
	if !present {
		return fmt.Sprintf("%s (the event has no field %s)", condition, c.Field)
	}
	return fmt.Sprintf("%s (the event has %q)", condition, shorten(fmt.Sprint(value)))
}

const (
	maxShownValues  = 4
	maxShownReasons = 4
	maxShownText    = 120
)

func joinReasons(reasons []string) string {
	if len(reasons) > maxShownReasons {
		reasons = append(reasons[:maxShownReasons:maxShownReasons], fmt.Sprintf("%d more", len(reasons)-maxShownReasons))
	}
	return strings.Join(reasons, "; ")
}

func shorten(text string) string {
	if len(text) <= maxShownText {
		return text
	}
	end := maxShownText
	for !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end] + "…"
}
