package pipeline

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// keptSections are the parts of a brief that a correction can lose by
// accident: a model returns the whole brief, and often leaves a section out at
// the end. Facts that can stand for a disputed claim, such as the actor, are
// not among them, and vendors and products are restored from the sources.
var keptSections = []string{"iocs", "qa_status", "references", "source_assessment", "tags", "ttps"}

// restoreUndisputedSections puts a section back into a corrected brief that is
// missing as a whole although the check did not dispute it. Of an action plan
// each list counts as a section. Entries stay out that repeat a disputed
// statement, or something it names that the correction removed everywhere. It
// returns the brief and the names of the restored sections.
func restoreUndisputedSections(beforeYAML, correctedYAML string, checked *GroundingResult) (string, []string) {
	var before, corrected map[string]any
	if yaml.Unmarshal([]byte(beforeYAML), &before) != nil || yaml.Unmarshal([]byte(correctedYAML), &corrected) != nil || corrected == nil {
		return correctedYAML, nil
	}
	var fields []string
	for _, issue := range checked.Issues {
		field, _, _ := strings.Cut(issue, ":")
		fields = append(fields, listPosition.ReplaceAllString(strings.ToLower(strings.TrimSpace(field)), ""))
	}
	statements := slices.Clone(checked.Quotes)
	for _, finding := range checked.Findings {
		statements = append(statements, finding.BriefQuote)
	}
	var claims []*regexp.Regexp
	for _, statement := range statements {
		if text := normalizeForQuote(statement); text != "" {
			claims = append(claims, regexp.MustCompile(regexp.QuoteMeta(text)))
		}
		for _, name := range namesIn(statement) {
			word := regexp.MustCompile(`(^|[^\pL\pN])` + regexp.QuoteMeta(normalizeForQuote(name)) + `($|[^\pL\pN])`)
			if !anyText(corrected, word.MatchString) {
				claims = append(claims, word)
			}
		}
	}
	// The check does not always name the plan before one of its lists.
	disputed := func(name string) bool {
		return slices.ContainsFunc(fields, func(field string) bool {
			return field == name || strings.HasPrefix(field, name+".") || strings.HasPrefix(name, field+".")
		})
	}
	var restored []string
	restore := func(from, to map[string]any, key, path string) {
		if from[key] == nil || to[key] != nil || disputed(path) || disputed(key) {
			return
		}
		if section := withoutClaims(from[key], claims); section != nil {
			to[key] = section
			restored = append(restored, path)
		}
	}
	for _, key := range keptSections {
		restore(before, corrected, key, key)
	}
	plan, _ := before["action_plan"].(map[string]any)
	now, _ := corrected["action_plan"].(map[string]any)
	if now == nil {
		now = map[string]any{}
	}
	for _, key := range slices.Sorted(maps.Keys(plan)) {
		restore(plan, now, key, "action_plan."+key)
	}
	if len(restored) == 0 {
		return correctedYAML, nil
	}
	if len(now) > 0 {
		corrected["action_plan"] = now
	}
	out, err := yaml.Marshal(corrected)
	if err != nil {
		return correctedYAML, nil
	}
	slices.Sort(restored)
	return string(out), restored
}

var listPosition = regexp.MustCompile(`\[[^\]]*\]`)

// namesIn returns the words of a statement that stand for one thing: addresses,
// files, versions, identifiers and proper names.
func namesIn(statement string) []string {
	var names []string
	begins := true // a sentence, whose first word is a capital anyway
	for _, word := range strings.Fields(statement) {
		name := strings.Trim(word, ".,;:!?\"'`()[]{}<>")
		first, _ := utf8.DecodeRuneInString(name)
		switch {
		case len(name) < 3: // also a count such as 21
		case strings.ContainsAny(name, `0123456789/\_@`), strings.ContainsAny(name, ".:") && len(name) > 3, !begins && unicode.IsUpper(first):
			names = append(names, name)
		}
		begins = strings.ContainsAny(word[len(word)-1:], ".!?:")
	}
	return names
}

// withoutClaims returns a section without what holds one of the claims: the
// entries of a list, or any other section as a whole. It is nil when nothing
// is left.
func withoutClaims(section any, claims []*regexp.Regexp) any {
	disputed := func(v any) bool {
		return slices.ContainsFunc(claims, func(claim *regexp.Regexp) bool { return anyText(v, claim.MatchString) })
	}
	list, ok := section.([]any)
	if !ok {
		if disputed(section) {
			return nil
		}
		return section
	}
	if list = slices.DeleteFunc(slices.Clone(list), disputed); len(list) == 0 {
		return nil
	}
	return list
}
