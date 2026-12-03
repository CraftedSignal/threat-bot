package pipeline

import (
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
