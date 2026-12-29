package pipeline

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/sigma"
)

// groundingEvidence supplements only the candidate's subject CVEs that the
// brief names. Merely verifying an invented CVE must never make it part of the
// source, and neither must a CVE the source only cross-references. Primary
// fields precede long article text so truncation cannot silently discard the
// affected range or fixed release.
func (p *Pipeline) groundingEvidence(item scraper.RawItem, extraction *ExtractionResult, briefYAML string) string {
	source := groundingSource(item)
	if p.cveVerifier == nil {
		return source
	}
	primary := p.verifiedPrimaryEvidence(groundingPrimaryCVEs(item, extraction, briefYAML))
	if primary == "" {
		return source
	}
	return primary + "\nOriginal source:\n" + source
}

// candidateSubjectCVEs returns the vulnerabilities a candidate is about, among
// the CVEs its source text names. Their CVE records are the candidate's
// primary evidence: the writer and the checker receive them as verified facts,
// and their affected products and ranges are written into the brief by code.
//
// A feed item that names CVEs in its title or feed metadata, or marks its body
// CVEs as subjects, has declared them. Any other CVE in its body is then a
// cross-reference, whatever the extraction model listed: a vendor shipped the
// mitigation for CVE-2026-145693 under the identifier CVE-2026-42897, so every
// report of the new flaw named both, and the older record's products entered
// the new brief and quarantined it. Only an item that declares no CVE takes the
// extraction's confirmed subjects. A candidate with neither has no primary
// record: a record of unknown relevance must not scope a brief.
func candidateSubjectCVEs(item scraper.RawItem, extraction *ExtractionResult) map[string]bool {
	declared := subjectCVEs(item)
	if len(declared) == 0 {
		declared = confirmedExtractionCVEs(item, extraction)
	}
	asserted := map[string]bool{}
	for _, id := range sourceCVEPattern.FindAllString(item.Title+"\n"+groundingSource(item), -1) {
		asserted[strings.ToUpper(id)] = true
	}
	subjects := map[string]bool{}
	for _, raw := range declared {
		if id := strings.ToUpper(raw); asserted[id] {
			subjects[id] = true
		}
	}
	return subjects
}

// groundingPrimaryCVEs are the candidate's subject CVEs that the brief names,
// in the order the grounding evidence lists their primary records.
func groundingPrimaryCVEs(item scraper.RawItem, extraction *ExtractionResult, briefYAML string) []string {
	targets := groundingTargetCVEs(parseBriefFrontmatter(briefYAML))
	var ids []string
	for id := range candidateSubjectCVEs(item, extraction) {
		if targets[id] {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// groundingPrimaryFacts returns the structured record facts of the brief's
// grounding evidence, split by whether the checker receives them intact.
func (p *Pipeline) groundingPrimaryFacts(item scraper.RawItem, extraction *ExtractionResult, briefYAML string) primaryRecordFacts {
	if p.cveVerifier == nil {
		return primaryRecordFacts{}
	}
	_, facts := p.verifiedPrimaryFacts(groundingPrimaryCVEs(item, extraction, briefYAML))
	return facts
}

// injectSourceRanges renders the scope stated by the item and by the primary
// records in the brief's grounding evidence.
func (p *Pipeline) injectSourceRanges(briefYAML string, item scraper.RawItem, extraction *ExtractionResult) string {
	return injectAffectedRanges(briefYAML, item, p.groundingPrimaryFacts(item, extraction, briefYAML))
}

// Both generation and independent grounding use this bounded representation.
// Every record retains its CVE/product identity; truncation never splices facts.
func (p *Pipeline) verifiedPrimaryEvidence(ids []string) string {
	evidence, _ := p.verifiedPrimaryFacts(ids)
	return evidence
}

// verifiedPrimaryFacts builds the bounded evidence text and reports which
// structured facts it carries intact. A fact the size limit or a cross-record
// reference kept out is incomplete, and a record that lost affected entries
// marks the facts truncated.
func (p *Pipeline) verifiedPrimaryFacts(ids []string) (string, primaryRecordFacts) {
	var evidence strings.Builder
	var facts primaryRecordFacts
	omitted := false
	add := func(line string) bool {
		if evidence.Len()+len(line)+1 > maxCNAEvidenceBytes-512 {
			omitted = true
			return false
		}
		evidence.WriteString(line)
		evidence.WriteByte('\n')
		return true
	}
	for _, id := range ids {
		firstIncluded, firstIncomplete := len(facts.Included), len(facts.Incomplete)
		meta := p.cveVerifier.GetMeta(id)
		if meta == nil || !meta.Exists || meta.Verification.Status != "verified" {
			continue
		}
		add("CVE Program source for " + id + ": https://cveawg.mitre.org/api/cve/" + id)
		if meta.CNAAffectedIncomplete {
			facts.Truncated = true
		}
		for _, fact := range meta.CNAFacts {
			if fact.CVEID != id {
				omitted = true
				facts.Incomplete = append(facts.Incomplete, fact)
				continue
			}
			crossRecord := false
			for _, cited := range sourceCVEPattern.FindAllString(fact.Product+"\n"+fact.Text, -1) {
				if !strings.EqualFold(cited, id) {
					crossRecord = true
				}
			}
			if crossRecord {
				omitted = true
				facts.Incomplete = append(facts.Incomplete, fact)
				continue
			}
			raw, err := json.Marshal(fact)
			if err != nil || !add(string(raw)) {
				facts.Incomplete = append(facts.Incomplete, fact)
				continue
			}
			facts.Included = append(facts.Included, fact)
		}
		gap := currentPrimaryCoverage(meta.CNAGap, primaryRecordFacts{Included: facts.Included[firstIncluded:], Incomplete: facts.Incomplete[firstIncomplete:], Truncated: meta.CNAAffectedIncomplete})
		if len(meta.CNAFacts) == 0 && gap == "" {
			gap = "unknown: primary applicability and remediation coverage has not been established"
		}
		if gap != "" {
			add(id + " coverage: " + gap)
		}
	}
	if evidence.Len() == 0 {
		return "", primaryRecordFacts{}
	}
	if omitted || facts.Truncated {
		evidence.WriteString("Coverage incomplete: size limits or cross-record references omitted source fields. Do not infer missing facts.\n")
	}
	if guidance := primaryRangeGuidance(facts); guidance != "" {
		add(strings.TrimSuffix(guidance, "\n"))
	}
	if guidance := unresolvedPrimaryScopeGuidance(facts); guidance != "" {
		// Keep machine-derived guidance inside the same evidence budget as the
		// source facts. A dense CVE record must not bypass the bounded input size.
		add(strings.TrimSuffix(guidance, "\n"))
	}
	if guidance := releaseBoundRemediationGuidance(facts); guidance != "" {
		add(strings.TrimSuffix(guidance, "\n"))
	}
	return "Verified primary CVE evidence. Keep each fact attached to its CVE and product; a record-wide solution is not a fix for every product. Resolve conflicts through explicit uncertainty or editorial review.\n" + evidence.String(), facts
}

// Generated briefs do not yet carry the pipeline-owned cves list. Narrative
// identities are eligible too; IDs in slugs, URLs or verification bookkeeping
// alone cannot establish a grounding target.
func groundingTargetCVEs(doc map[string]any) map[string]bool {
	ids := briefCVEIDs(doc)
	for _, field := range []string{"title", "summary", "content"} {
		for _, id := range sourceCVEPattern.FindAllString(publicationString(doc[field]), -1) {
			ids[strings.ToUpper(id)] = true
		}
	}
	return ids
}

// Bound external verification before generation; independent grounding still
// verifies generated targets that fall outside this initial lookup budget.
const maxAssemblyEvidenceCVEs = 32
const assemblyEvidenceIncomplete = "Initial primary evidence coverage incomplete: some source CVEs could not be checked or exceeded the lookup budget. Do not infer their applicability or remediation.\n"

func (p *Pipeline) assembleWithVerifiedEvidence(ctx context.Context, item scraper.RawItem, extraction *ExtractionResult, rules []sigma.Rule, revision ...*editorialCorrectionFeedback) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var primary string
	if p.cveVerifier != nil {
		ids := assemblyEvidenceCVEs(item, extraction)
		incomplete := len(ids) > maxAssemblyEvidenceCVEs
		ids = ids[:min(len(ids), maxAssemblyEvidenceCVEs)]
		for _, id := range ids {
			if _, err := p.cveVerifier.checkCVE(ctx, id); err != nil {
				if ctx.Err() != nil {
					return "", ctx.Err()
				}
				incomplete = true
			}
			if meta := p.cveVerifier.GetMeta(id); meta == nil || meta.CNAUnavailable || meta.Verification.Status == "unavailable" {
				incomplete = true
			}
		}
		primary = p.verifiedPrimaryEvidence(ids)
		if incomplete {
			primary += assemblyEvidenceIncomplete
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return p.assembler.assemble(ctx, item, extraction, rules, primary, revision...)
}

// The writer receives the records of the candidate's subject CVEs, the same
// set the checker is given for the CVEs the brief names. A record only one of
// them saw would let the writer state facts the checker cannot verify.
func assemblyEvidenceCVEs(item scraper.RawItem, extraction *ExtractionResult) []string {
	subjects := candidateSubjectCVEs(item, extraction)
	var ids []string
	add := func(group []string) {
		group = append([]string(nil), group...)
		sort.Strings(group)
		for _, raw := range group {
			id := strings.ToUpper(raw)
			if subjects[id] {
				ids = append(ids, id)
				delete(subjects, id)
			}
		}
	}
	// Dedicated feed identity outranks the other CVEs of a long title;
	// otherwise those can exhaust the lookup budget.
	if item.Source == "nvd" || item.Source == "ghsa" || item.Source == "cisa-kev" {
		add(sourceCVEPattern.FindAllString(item.Metadata["cve"]+" "+item.Metadata["cves"], -1))
	}
	var remaining []string
	for id := range subjects {
		remaining = append(remaining, id)
	}
	add(remaining)
	return ids
}
