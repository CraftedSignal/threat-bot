package publicfeed

import (
	"html"
	"regexp"
	"strings"
	"unicode"
)

// ContentQualityInput is shared by internal publication and public Markdown
// validation. These checks assess readiness; source grounding checks accuracy.
type ContentQualityInput struct {
	Summary, Content string
	HasCVE           bool
	ActionPlan       map[string]any
}

// The objections a writer can settle by correcting the text.
const (
	MissingResponse = "CVE brief requires a substantive recommendation or evidence-backed action plan beyond inventory or verifying usage; include remediation or a concrete step to confirm it"
	ScoreOnlyImpact = "impact section only reports a score or severity; explain source-supported consequences or state that impact details are unavailable"
)

// ContentQualityIssues rejects empty or operationally incomplete text without
// imposing a length target or demanding details absent from the source.
func ContentQualityIssues(input ContentQualityInput) []string {
	var issues []string
	content := input.Content
	if !substantiveMarkdown(content) {
		issues = append(issues, "content must contain substantive brief text")
	} else if normalizeText(plainText(prose(content))) == normalizeText(plainText(input.Summary)) {
		issues = append(issues, "content repeats the summary without additional analysis or guidance")
	}
	if input.HasCVE {
		if !hasResponse(content, input.ActionPlan) {
			issues = append(issues, MissingResponse)
		}
		if impact := markdownSection(content, map[string]bool{"impact": true, "impact & exploitation status": true}); scoreOnlyImpact(impact) {
			issues = append(issues, ScoreOnlyImpact)
		}
	}
	return issues
}

var headingPattern = regexp.MustCompile(`^(#{1,6})\s+(.+?)\s*#*\s*$`)
var commentPattern = regexp.MustCompile(`(?s)<!--.*?(?:-->|$)`)
var linkDefinitionPattern = regexp.MustCompile(`^\s*\[[^\]]+\]:\s*\S+`)
var inlineLinkPattern = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
var htmlTagPattern = regexp.MustCompile(`</?[A-Za-z][^>\n]*>`)
var listMarkerPattern = regexp.MustCompile(`(?m)^\s*(?:[-*+]|\d+[.)])\s+(?:\[[ xX]\]\s+)?`)

func normalizeText(value string) string {
	return strings.ToLower(strings.Join(strings.Fields(value), " "))
}

func prose(text string) string {
	var lines []string
	fence := ""
	for _, line := range strings.Split(commentPattern.ReplaceAllString(text, ""), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			marker := line[:3]
			switch fence {
			case "":
				fence = marker
			case marker:
				fence = ""
			}
			continue
		}
		if fence != "" || strings.Trim(line, "#*_~-+> \t") == "" || headingPattern.MatchString(line) || linkDefinitionPattern.MatchString(line) {
			continue
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func substantiveMarkdown(text string) bool {
	for _, line := range strings.Split(prose(text), "\n") {
		if MeaningfulText(line) {
			return true
		}
	}
	return false
}

// MeaningfulText and HasTelemetry keep detection coverage checks consistent
// with the same placeholder/formatting rules used by the publication contract.
func MeaningfulText(value any) bool {
	text, _ := value.(string)
	text = plainText(text)
	switch strings.ToLower(text) {
	case "", "n/a", "na", "none", "null", "unknown", "unspecified", "tbd", "todo", "not applicable":
		return false
	}
	return strings.IndexFunc(text, unicode.IsLetter) >= 0
}

func HasTelemetry(value any) bool {
	switch names := value.(type) {
	case []any:
		for _, name := range names {
			if MeaningfulText(name) {
				return true
			}
		}
	case []string:
		for _, name := range names {
			if MeaningfulText(name) {
				return true
			}
		}
	}
	return false
}

func plainText(text string) string {
	text = html.UnescapeString(htmlTagPattern.ReplaceAllString(text, ""))
	text = inlineLinkPattern.ReplaceAllString(text, "$1")
	text = listMarkerPattern.ReplaceAllString(text, "")
	return strings.Trim(text, "*_`~->+.,;:!? \t\n")
}

func markdownSection(content string, names map[string]bool) string {
	var lines []string
	fence, depth := "", 0
	for _, line := range strings.Split(commentPattern.ReplaceAllString(content, ""), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			marker := trimmed[:3]
			switch fence {
			case "":
				fence = marker
			case marker:
				fence = ""
			}
			continue
		}
		if fence != "" {
			continue
		}
		if heading := headingPattern.FindStringSubmatch(trimmed); heading != nil {
			if names[strings.ToLower(strings.TrimSpace(heading[2]))] {
				depth = len(heading[1])
			} else if depth > 0 && len(heading[1]) <= depth {
				depth = 0
			}
			continue
		}
		if depth > 0 && !linkDefinitionPattern.MatchString(trimmed) {
			lines = append(lines, trimmed)
		}
	}
	return prose(strings.Join(lines, "\n"))
}

var responseHeadings = map[string]bool{"recommendation": true, "recommendations": true, "recommended actions": true, "remediation": true, "mitigation": true, "mitigations": true, "response": true, "next steps": true}

// Actions begin a clause or follow an explicit instruction, which includes the
// advisory formula "users are recommended to". Matching a verb anywhere would
// also count nouns in "no patch is available" as instructions. The one capture
// group holds the negation of a formula ("are not advised to"), which is no
// instruction.
const instructionStart = `(?:^|[.!?;,\n]\s*|\b(?:and|then|should|must)\s+|\b(not\s+|never\s+)?(?:recommended|advised|urged|encouraged)\s+to\s+)`

var instructionVerbs = []*regexp.Regexp{
	regexp.MustCompile(`(?im)` + instructionStart + `(?:apply|install|deploy|upgrade|update|patch|disable|deactivate|remove|restrict|block|isolate|revoke|rotate|avoid|restore|roll back)\s+`),
	regexp.MustCompile(`(?im)` + instructionStart + `use\s+(?:the\s+)?(?:patched|fixed|updated)\s+`),
}
var nonActionTarget = regexp.MustCompile(`(?i)^(?:is|are|was|were|has|have|availability|information|details|status)\b`)
var advisoryAction = regexp.MustCompile(`(?i)\b(?:consult|check|review|monitor|confirm|contact|follow|refer to)\b[^\n.!?;]*\b(?:advisor(?:y|ies)|vendor|release notes|bulletins?|guidance|cited source|security updates?)\b`)

// When no fix exists yet, a response can say where it will appear: "monitor
// for updates from the Widget project". Updates count only as what is watched
// for; "check whether automatic updates are enabled" is a configuration check.
var fixWatch = regexp.MustCompile(`(?i)\b(?:monitor|watch|check|follow)\b[^\n.!?;]*\bfor\s+(?:(?:security|vendor|official|future|further|upcoming|new|firmware|software|product|status)\s+)*(?:updates|patches|fix(?:es)?|an?\s+(?:fix|patch|update))\b`)

// The pipeline's own wording for a record whose ranges cannot be mapped is to
// verify the installed branch against the vendor's guidance. Verifying usage or
// an inventory against it is not that, so "verify" counts only when it compares
// what is installed.
var guidanceComparison = regexp.MustCompile(`(?i)\bverify\b[^\n.!?;]*\b(?:installed|installations?|deployed|deployments?|running|versions?|branch(?:es)?|releases?|builds?)\b[^\n.!?;]*\bagainst\b[^\n.!?;]*\b(?:advisor(?:y|ies)|vendor|bulletins?|guidance)\b`)
var remediationContext = regexp.MustCompile(`(?i)\b(?:remediation|fix(?:es|ed)?|patch(?:es|ed)?|mitigation|security updates?|guidance|affected versions|response)\b`)
var inventoryObject = regexp.MustCompile(`(?i)\b(?:inventory|inventories|asset list|installation list|software list|asset register|cmdb)\b`)

// instructionTargets returns what each instruction in text acts on, up to the
// end of its sentence. Every instruction is read on its own, so one that does
// not count ("update the asset inventory") cannot hide a later one in the same
// sentence ("then disable the plugin").
func instructionTargets(text string) []string {
	var targets []string
	for _, verb := range instructionVerbs {
		for _, at := range verb.FindAllStringSubmatchIndex(text, -1) {
			if at[2] >= 0 {
				continue
			}
			target := text[at[1]:]
			if end := strings.IndexAny(target, ".!?;\n"); end >= 0 {
				target = target[:end]
			}
			targets = append(targets, target)
		}
	}
	return targets
}

// A response can say where the fix is without an imperative. That takes a
// sentence that ties a release to the fix in one of the ways below and denies
// nothing. A release number near a remediation word is not enough: "introduced
// by a patch in version 2.3.0" and "has yet to publish a patch for 1.0.11" hold
// both. A two-part number is a release only after "version" or "release", so a
// CVSS score is not read as one.
const (
	release  = `[("']?(?:v?\d+(?:\.\d+){2,}|(?:versions?|releases?)\s+v?\d+(?:\.\d+)+)`
	fewWords = `(?:\S+\s+){0,8}?`
	// A product name can be long: "updating the Widget Secure Server for
	// Example, Sample and other agents plugin to version 1.0.12".
	objectWords = `(?:\S+\s+){0,16}?`
)

var fixedRelease = []*regexp.Regexp{
	// "fixed in Widget 1.0.12", "addressed by updating to version 1.0.12"
	regexp.MustCompile(`(?i)\b(?:fixed|patched|resolved|addressed|remediated|corrected)\s+` + fewWords + `(?:in|with|by|since|as of)\s+` + fewWords + release),
	// "version 1.0.12 patches the issue", "1.0.12, which contains a fix"
	regexp.MustCompile(`(?i)(?:^|\s)` + release + `\S*\s+` + fewWords + `(?:(?:fix(?:es|ed)?|patch(?:es|ed)?)\s+(?:the|this|that|these|those|it|both|all|cve)\b|(?:resolv|address|remediat|correct|clos)(?:es|ed|e|s)\b|(?:contains?|includes?|provides?|delivers?|introduces?|adds?)\s+(?:an?\s+|the\s+)?(?:security\s+)?(?:fix|patch)(?:es)?\b|(?:as|is|are)\s+the\s+(?:resolution|fix|fixed\s+(?:versions?|releases?))\b)`),
	// "upgrading to 1.0.12 resolves it", "recommends updating the plugin to
	// 1.0.12". The bare verb counts only where a clause begins: in "a crafted
	// update request to version 1.0.11" it is a noun.
	regexp.MustCompile(`(?im)(?:\b(?:upgrading|updating|migrating)|(?:^|[.!?;:,\n]\s*)(?:upgrade|update|migrate))\s+` + objectWords + `to\s+` + fewWords + release),
	// "fixed releases are 4.3.2 and 4.5.0"
	regexp.MustCompile(`(?i)\b(?:fixed|patched)\s+(?:versions?|releases?)\s+(?:is|are)\s+` + fewWords + release),
	// "a fix is available in version 1.0.12"
	regexp.MustCompile(`(?i)\b(?:fix(?:es)?|patch(?:es)?|security\s+updates?)\s+` + fewWords + `(?:available|included|released|provided|shipped|delivered|published|implemented|introduced)\s+(?:in|with|as)\s+` + fewWords + release),
}

// A sentence denies the fix when it says there is none, that it is unknown, or
// that it is still to come. Words that often name the flaw itself ("bypass",
// "failure", "partial", "insufficient", "without") are left out, so "the
// authentication bypass was fixed in 1.0.12" is read as the fix it states.
var denial = regexp.MustCompile(`(?i)\b(?:no|not|never|none|nothing|neither|nor|cannot|unknown|unclear|unavailable|unverified|unconfirmed|unfixed|unpatched|unresolved|yet to|pending|tbd|expected|planned|scheduled|forthcoming|anticipated|awaited|will be|bypassed|fail(?:s|ed) to)\b|n['’‘ʼ]t\b`)

// Advisory prose can prescribe a workaround by stating its protective effect
// rather than using an imperative: "disabling the toggle prevents the issue".
// Require a clause beginning with a concrete operation on a named target and
// an affirmative effect on the threat. An attacker disabling logging, an
// inventory change, or a conjecture about a mitigation does not qualify.
var descriptiveMitigation = regexp.MustCompile(`(?i)(?:^|[:,]\s*)(?:disabling|deactivating|removing|restricting|blocking|isolating|revoking|rotating)\s+(.+?)\s+(?:prevents?|mitigates?|blocks?|stops?|avoids?)\s+(?:(?:the|this|that|further|successful)\s+)?(?:issue|vulnerability|exploit(?:ation)?|attacks?|unauthori[sz]ed access|arbitrary code execution)(?:\s+of\s+(?:(?:the|this|that)\s+)?(?:issue|vulnerability))?\s*$`)
var uncertainMitigation = regexp.MustCompile(`(?i)\b(?:may|might|could|possibly|potentially|perhaps)\b`)

func statesMitigation(text string) bool {
	for _, sentence := range sentences(text) {
		if denial.MatchString(sentence) || uncertainMitigation.MatchString(sentence) {
			continue
		}
		for _, match := range descriptiveMitigation.FindAllStringSubmatch(strings.TrimSpace(sentence), -1) {
			if MeaningfulText(match[1]) && !inventoryObject.MatchString(match[1]) {
				return true
			}
		}
	}
	return false
}

// sentences cuts text where a sentence ends: at "!", "?", ";" or a line break,
// and at a full stop unless it closes an abbreviation. That keeps "e.g. for
// version 1.0.11" in one piece, so a denial stays with the release it is about.
var sentenceBreak = regexp.MustCompile(`[!?;]+\s*|\.+\s+|\n+`)
var abbreviationEnd = regexp.MustCompile(`(?i)(?:^|[\s(])(?:e\.g|i\.e|etc|incl|vs|approx|inc|ltd|corp|ver)$`)

func sentences(text string) []string {
	var parts []string
	start := 0
	for _, at := range sentenceBreak.FindAllStringIndex(text, -1) {
		if text[at[0]] == '.' && abbreviationEnd.MatchString(text[start:at[0]]) {
			continue
		}
		parts = append(parts, text[start:at[0]])
		start = at[1]
	}
	return append(parts, text[start:])
}

func namesFixedRelease(text string) bool {
	for _, sentence := range sentences(text) {
		if denial.MatchString(sentence) {
			continue
		}
		for _, pattern := range fixedRelease {
			if pattern.MatchString(sentence) {
				return true
			}
		}
	}
	return false
}

func actionableResponse(text string) bool {
	text = plainText(prose(text))
	text = strings.NewReplacer("*", "", "`", "").Replace(text)
	if !MeaningfulText(text) {
		return false
	}
	for _, target := range instructionTargets(text) {
		target = strings.TrimSpace(target)
		for _, article := range []string{"the ", "a ", "an "} {
			target = strings.TrimPrefix(strings.ToLower(target), article)
		}
		if target == "the" || target == "a" || target == "an" || nonActionTarget.MatchString(target) {
			continue
		}
		// Updating an inventory changes our knowledge, not the affected
		// installation. A later, separately targeted mitigation can still count.
		object := strings.SplitN(strings.SplitN(target, " to ", 2)[0], " and ", 2)[0]
		if inventoryObject.MatchString(object) {
			continue
		}
		if MeaningfulText(target) {
			return true
		}
	}
	if namesFixedRelease(text) || statesMitigation(text) {
		return true
	}
	return (advisoryAction.MatchString(text) || fixWatch.MatchString(text) || guidanceComparison.MatchString(text)) && remediationContext.MatchString(text)
}

func hasResponse(content string, plan map[string]any) bool {
	if actionableResponse(markdownSection(content, responseHeadings)) {
		return true
	}
	for _, key := range []string{"immediate_actions", "mitigation_plan", "hunt_leads"} {
		items, _ := plan[key].([]any)
		for _, item := range items {
			entry, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if key == "hunt_leads" {
				if MeaningfulText(entry["lead"]) && MeaningfulText(entry["evidence"]) && HasTelemetry(entry["data_needed"]) {
					return true
				}
			} else if action, ok := entry["action"].(string); ok && actionableResponse(action) && MeaningfulText(entry["evidence"]) {
				return true
			}
		}
	}
	return false
}

var wordPattern = regexp.MustCompile(`[a-z]+`)
var digitPattern = regexp.MustCompile(`[0-9]`)
var cvssVectorPattern = regexp.MustCompile(`(?i)\bCVSS:[234](?:\.[0-9]+)?(?:/[A-Z][A-Z0-9]*:[A-Z0-9.]+)+`)
var metricAttribution = regexp.MustCompile(`(?im)(?:^|\n)\s*(?:according to|per)\s+[^,\n]+,\s*`)
var metricWords = map[string]bool{"the": true, "this": true, "vulnerability": true, "vulnerabilities": true, "has": true, "have": true, "been": true, "is": true, "was": true, "are": true, "a": true, "an": true, "assigned": true, "rated": true, "rating": true, "with": true, "of": true, "and": true, "as": true, "its": true, "it": true, "cvss": true, "v": true, "version": true, "base": true, "score": true, "scores": true, "severity": true, "critical": true, "high": true, "medium": true, "low": true, "none": true, "impact": true}

func scoreOnlyImpact(text string) bool {
	plain := strings.ToLower(plainText(text))
	plain = metricAttribution.ReplaceAllString(plain, "")
	hasVector := cvssVectorPattern.MatchString(plain)
	plain = cvssVectorPattern.ReplaceAllString(plain, "")
	words := wordPattern.FindAllString(plain, -1)
	if len(words) == 0 {
		return hasVector || digitPattern.MatchString(plain)
	}
	for _, word := range words {
		if !metricWords[word] {
			return false
		}
	}
	return true
}
