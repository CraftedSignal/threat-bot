package pipeline

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// Keep all substantive guidance. Only the schema-shaped field examples and
// four lengthy sample Sigma rules are removed. The field guide's unique body
// instructions remain verbatim, along with Sigma syntax and structure. This
// does not assume that an advisory lacks detector-grade behavior.
var compactAdvisorySystemPrompt = func() string {
	prefix, fieldGuide, found := strings.Cut(briefSystemPrompt, "FIELD GUIDE (")
	if !found {
		panic("brief field guide boundary missing")
	}
	_, requirements, found := strings.Cut(fieldGuide, "QUALITY REQUIREMENTS:")
	if !found {
		panic("brief quality boundary missing")
	}
	_, body, found := strings.Cut(fieldGuide, "content: |\n")
	if !found {
		panic("brief content guide missing")
	}
	body, _, found = strings.Cut(body, "\ntags:")
	if !found {
		panic("brief content guide end missing")
	}
	before, examples, found := strings.Cut(requirements, "EXAMPLE SIGMA RULES (")
	if !found {
		panic("brief Sigma examples boundary missing")
	}
	_, after, found := strings.Cut(examples, "\nIOCs:\n")
	if !found {
		panic("brief Sigma examples end missing")
	}
	return prefix + "FIELD GUIDE: Use the attached response schema for all fields, types, allowed values, structured detections and test events. Supply its required identity, title, summary, severity and content fields; omit optional fields without evidence.\n\nContent body guide:\n" + body + "\n\nQUALITY REQUIREMENTS:" + before + "IOCs:\n" + after
}()

func assemblySystemPrompt(item scraper.RawItem) string {
	switch item.Source {
	case "nvd", "ghsa", "cisa-kev", "bsi":
		return compactAdvisorySystemPrompt
	default:
		return briefSystemPrompt
	}
}

// Added only to new NVD assembly requests. The base prompt remains the
// checkpoint identity and the exact legacy assembly-cache lookup key.
const nvdAssemblyPrivilegeGuidance = `

NVD ATT&CK MAPPING: Authenticated execution or file inclusion using an attacker's existing permissions alone does not establish privilege escalation. Use the Privilege Escalation tactic only when the source describes gaining greater privileges; keep a supported mapping when it does.`

const nvdAssemblyVersionConflictGuidance = `

NVD CONTRADICTORY VERSION SCOPE: If an advisory description says all versions are affected but its supplied structured evidence limits affected versions or lists other versions as unaffected, do not present either scope as undisputed. Attribute the conflicting statements to their source, include the listed product-specific ranges exactly, and state that applicability outside those ranges is unresolved. Do not generalize this rule to a record without that conflict.`

// All stages that write or judge a record use the same attribution policy.
// Replacing a description's prerequisite with the CVSS vector's prerequisite
// merely reverses the contradiction and makes the next repair undo this one.
const recordAssessmentAttribution = `

RECORD ASSESSMENT ATTRIBUTION: A CVE record's title, description and CVSS assessments can disagree about authentication, privileges, interaction or attack vector. Attribute each conflicting prerequisite to the part of the record or assessor that states it, and state that the prerequisite is unresolved; do not silently replace one with another or present them as one consistent requirement. A CVSS PR:L assessment is an assessor's vector, not proof that the description's unauthenticated attacker requires a login. Preserve each supplied assessment with its own assessor and CVE. This does not excuse a claim absent from every supplied source, a misattributed score, or a wrong affected/fixed release or exploitation status. If the evidence does not conflict, report the supported prerequisite normally.`

func recordAssessmentWritingGuidance(item scraper.RawItem, primary ...string) string {
	if sourceCVEPattern.MatchString(item.Title + "\n" + item.Content + "\n" + item.SourceID + "\n" + strings.Join(primary, "\n")) {
		return recordAssessmentAttribution
	}
	return ""
}

const nvdPackageScopeGuidance = `

PACKAGE-LEVEL APPLICABILITY: When supplied primary evidence distinguishes affected and unaffected packages within the same product, preserve that distinction in the brief, naming the relevant packages and their stated status. Keep statuses bound to the exact CVE, product and package; do not list unaffected packages as affected, and do not generalize a package status to the whole product or infer an unstated version range. Honor version-specific exceptions to defaultStatus; do not describe a package as wholly affected or unaffected when explicit version entries say otherwise.`

// Add narrow guidance only when source evidence presents these risks. Leaving
// unrelated requests byte-identical preserves their existing cache keys.
func assemblyScopeGuidance(item scraper.RawItem, primaryEvidence string) string {
	evidence := item.Title + "\n" + item.Content + "\n" + primaryEvidence
	lower := strings.ToLower(evidence)
	var guidance strings.Builder
	if strings.Contains(lower, "partial mitigation") || strings.Contains(lower, "partially mitigat") {
		guidance.WriteString("\n\nTreat a partial mitigation as partial: preserve the stated limits and do not describe it as a complete fix unless the evidence says so.")
	}
	if hasMultipleCVEs(evidence) {
		guidance.WriteString("\n\nDo not transfer a claim between CVEs: bind each impact, prerequisite, affected product and remedy to the specific CVE supported by the evidence; use a cross-reference when its context unambiguously resolves it, and leave ambiguous links unresolved.")
	}
	return guidance.String()
}

func hasMultipleCVEs(evidence string) bool {
	ids := map[string]bool{}
	for _, id := range sourceCVEPattern.FindAllString(evidence, -1) {
		ids[strings.ToUpper(id)] = true
		if len(ids) > 1 {
			return true
		}
	}
	return false
}

const assemblyRuleSourceGuidance = `

SIGMA RULE SOURCE: Describe what the rule detects. Its detection logic and ATT&CK tags do not establish an observed attack by themselves. Do not invent a campaign, persistence mechanism or attack chain beyond what the rule's source describes. Preserve source-supported detection behavior and mappings; do not expand them into incidents or stages absent from the source.`

const assemblyExtractedMappingGuidance = `

EXTRACTED ATT&CK CANDIDATES: Extracted tactics, techniques and summaries are intermediate model suggestions, not independent evidence; verify each mapping against the original source or verified primary evidence before including it or using it to infer an attack stage. Do not turn a tactic label into a factual claim about exploitation, persistence or increased privilege. Keep mappings supported by the described behavior even when the source does not name ATT&CK.`

const assemblyReleaseRemediationGuidance = `

RELEASE-SPECIFIC REMEDIATION: Preserve every supplied affected branch and its own fixed release, including complete SP/CU/SU qualifiers and branch-specific prerequisites. Do not collapse separate supported release lines into one fix or transfer a fix to another product/CVE. Where a branch has no source-supported fixed release, state that gap; do not invent a fixed version and keep any supplied workaround with its stated limits.`

// These append-only instructions apply to fresh generations. Base prompts stay
// unchanged so paid checkpoints and exact previous assembly requests remain usable.
func assemblyFirstPassGuidance(item scraper.RawItem, extraction *ExtractionResult, primaryEvidence string) string {
	var guidance strings.Builder
	if item.SigmaRule != nil || item.Source == "sigma-hq" {
		guidance.WriteString(assemblyRuleSourceGuidance)
	}
	if extraction != nil && (len(extraction.Tactics) > 0 || len(extraction.Techniques) > 0) {
		guidance.WriteString(assemblyExtractedMappingGuidance)
	}
	if hasReleaseSpecificRemediation(item.Title + "\n" + item.Content + "\n" + primaryEvidence) {
		guidance.WriteString(assemblyReleaseRemediationGuidance)
	}
	return guidance.String()
}

var (
	assemblyRemedyPattern           = regexp.MustCompile(`(?i)\b(?:fix(?:es|ed)?|patch(?:es|ed)?|remediat(?:ion|e|ed)|security updates?|upgrad(?:e|ed))\b`)
	assemblyQualifiedReleasePattern = regexp.MustCompile(`(?i)\b(?:(?:SP|CU|SU|HF)\s*\d+|(?:service pack|cumulative update|update rollup|hotfix)\s*\d+)\b`)
	assemblyUnknownFixPattern       = regexp.MustCompile(`(?i)\b(?:(?:fixed|patched) (?:version|release)\s*(?:(?:is|are)\s+)?(?:not (?:yet )?(?:available|published|specified|known)|unknown|unavailable|pending|unspecified)|no (?:fix|patch) (?:is )?(?:yet )?available)\b`)
	assemblyReleaseVersionPattern   = regexp.MustCompile(`(?i)\bv?\d+\.\d+(?:\.\d+)*\b`)
	assemblyReleaseBranchPattern    = regexp.MustCompile(`(?i)\b(?:branches|branch|release lines?|release streams?)\b`)
	assemblyCVSSMetricPattern       = regexp.MustCompile(`(?i)\bCVSS(?:\s*(?:v(?:ersion)?|base\s+score|score))?\s*:?\s*\d+(?:\.\d+)?(?:/[A-Z][A-Z0-9]*:[A-Z0-9.]+)*(?:\s+(?:base\s+)?score\s*:?\s*\d+(?:\.\d+)?)?`)
)

// This only selects extra writing guidance; it does not infer a fix, parse an
// affected range, or remove facts. A normal affected/fixed pair in one branch
// keeps its exact existing prompt, as does unrelated prose containing numbers.
func hasReleaseSpecificRemediation(evidence string) bool {
	// Primary metric facts and CVSS notation carry schema versions and scores,
	// not product releases. Filter only this selector's view: the writer and
	// independent checker must still receive every original evidence field.
	var releaseEvidence strings.Builder
	for _, line := range strings.Split(evidence, "\n") {
		var fact cnaSourceFact
		if json.Unmarshal([]byte(line), &fact) == nil && fact.Kind == "metric" {
			continue
		}
		releaseEvidence.WriteString(assemblyCVSSMetricPattern.ReplaceAllString(line, ""))
		releaseEvidence.WriteByte('\n')
	}
	evidence = releaseEvidence.String()
	if !assemblyRemedyPattern.MatchString(evidence) {
		return false
	}
	if assemblyQualifiedReleasePattern.MatchString(evidence) || assemblyUnknownFixPattern.MatchString(evidence) {
		return true
	}
	versions, branches := map[string]bool{}, map[string]bool{}
	for _, version := range assemblyReleaseVersionPattern.FindAllString(evidence, -1) {
		version = strings.TrimLeft(version, "vV")
		versions[version] = true
		parts := strings.Split(version, ".")
		branch := parts[0]
		if len(parts) > 2 {
			branch += "." + parts[1]
		}
		branches[branch] = true
	}
	return len(branches) > 1 || len(versions) > 1 && assemblyReleaseBranchPattern.MatchString(evidence)
}
