package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"gopkg.in/yaml.v3"
)

const huntLeadRepairSystem = `You are a threat hunting assistant. A threat brief names source-supported ATT&CK techniques but gives defenders no rule or hunt lead to look for them. Write hunt leads grounded only in the supplied source.

Respond with JSON only: {"hunt_leads": [{"lead": "...", "technique_id": "T1234", "data_needed": ["..."], "priority": "high|medium|low", "confidence": "high|medium|low", "disposition": "hunt_now|defer|close_gap_first|convert_to_detection", "evidence": "..."}]}

Name the product-native telemetry in data_needed, describe the behavioral search or grouping in lead, and quote or closely tie evidence to the source. Cover every listed technique. Do not invent event IDs, field names, or thresholds the source does not provide.`

type huntLeadSuggestion struct {
	Lead        string   `json:"lead"`
	TechniqueID string   `json:"technique_id"`
	DataNeeded  []string `json:"data_needed"`
	Priority    string   `json:"priority"`
	Confidence  string   `json:"confidence"`
	Disposition string   `json:"disposition"`
	Evidence    string   `json:"evidence"`
}

type huntLeadRepairResult struct {
	HuntLeads []huntLeadSuggestion `json:"hunt_leads"`
}

// huntLeadGeneratedNote is the validation note of a draft whose hunt lead a
// model wrote after the brief was assembled.
const huntLeadGeneratedNote = "hunt lead generated to cover source-supported TTPs"

const (
	// huntLeadRefusedHeading starts the part of a request that tells the lead
	// writer what the fact check refused in its answer before.
	huntLeadRefusedHeading = "## Refused by the fact check"
	// maxHuntLeadRefusedLen bounds that part: the findings are model-written.
	maxHuntLeadRefusedLen = 4000
)

// huntLeadEvidence is the text a hunt lead is written from and checked
// against: a source item while its brief is assembled, and the brief itself
// once the item is gone (see briefHuntLeadEvidence).
type huntLeadEvidence struct {
	subject slog.Attr // names the item or the draft in the log
	title   string
	written string // what the writer reads, under the title
	checked string // what the lead is checked against, under the title
	url     string // the item's own URL, when the evidence is an item
}

func itemHuntLeadEvidence(item scraper.RawItem) huntLeadEvidence {
	return huntLeadEvidence{subject: slog.String("source_id", item.SourceID), title: item.Title, written: item.Content, checked: groundingSource(item), url: item.URL}
}

// huntLeadOutcome is the result of one attempt to give a brief a hunt lead.
// The brief is changed only by huntLeadAdded.
type huntLeadOutcome int

const (
	huntLeadAdded      huntLeadOutcome = iota // the brief carries a grounded lead now
	huntLeadRejected                          // the brief needs no lead, or the model's answer gave no usable, grounded lead
	huntLeadUnanswered                        // no usable answer: paid work is deferred, the run is stopping, the provider failed, or the answer does not decode
)

// huntLeadFailure tells a model call the provider stopped from one that got no
// usable answer. An answer that was cut off or blocked comes back the same for
// the same request. Any other failure can pass: the provider was unavailable,
// paid work was deferred, or the answer did not decode, which the next answer
// to the same request may. The clients report an undecodable answer with a
// typed error from one call and an untyped one from another, so it is not
// told apart here. The difference matters to a caller that counts attempts,
// and that caller has to bound the requests it repeats.
func huntLeadFailure(err error) huntLeadOutcome {
	var stopped *llm.FinishReasonError
	if errors.As(err, &stopped) {
		return huntLeadRejected
	}
	return huntLeadUnanswered
}

// writeHuntLead makes one request for the hunt lead of a brief that names TTPs
// but has no rule or hunt lead: a lead covering them, written from the
// evidence. refused holds the findings of the fact check on the answer to the
// same request before, and is empty for the first request. Any outcome but
// huntLeadAdded returns the brief as it was.
func (p *Pipeline) writeHuntLead(ctx context.Context, evidence huntLeadEvidence, briefYAML string, refused []string) (string, huntLeadOutcome) {
	var brief map[string]any
	if err := yaml.Unmarshal([]byte(briefYAML), &brief); err != nil || !lacksDetectionCoverage(brief) {
		return briefYAML, huntLeadRejected
	}

	techniques := map[string]bool{}
	var listed []string
	for _, entry := range briefTTPs(brief) {
		ttp, ok := asStringMap(entry)
		if !ok {
			continue
		}
		id := strings.ToUpper(publicationString(ttp["technique_id"]))
		if id == "" || techniques[id] {
			continue
		}
		techniques[id] = true
		listed = append(listed, fmt.Sprintf("- %s: %s (evidence: %s)", id, publicationString(ttp["technique_name"]), publicationString(ttp["evidence"])))
	}

	source := evidence.title + "\n\n" + evidence.written
	if len(source) > maxSourceLen {
		source = truncateUTF8(source, maxSourceLen)
	}
	prompt := fmt.Sprintf("## Source\n%s\n\n## Brief title\n%s\n\n## Techniques needing a hunt lead\n%s\n\nWrite hunt leads covering these techniques.", source, publicationString(brief["title"]), strings.Join(listed, "\n"))
	prompt += huntLeadRefusedPrompt(refused)

	var result huntLeadRepairResult
	if err := p.llmClient.GenerateJSON(llm.WithCallMetadata(ctx, llm.CallMetadata{Stage: "hunt_lead_repair"}), prompt, huntLeadRepairSystem, &result); err != nil {
		p.logger.Info("hunt lead repair unavailable; holding brief for review", evidence.subject, "error", err)
		return briefYAML, huntLeadFailure(err)
	}

	var leads []any
	for _, s := range result.HuntLeads {
		if strings.TrimSpace(s.Lead) == "" || !techniques[strings.ToUpper(strings.TrimSpace(s.TechniqueID))] {
			continue
		}
		lead := map[string]any{"lead": strings.TrimSpace(s.Lead), "technique_id": strings.ToUpper(strings.TrimSpace(s.TechniqueID))}
		for key, value := range map[string]string{"priority": s.Priority, "confidence": s.Confidence, "disposition": s.Disposition, "evidence": s.Evidence} {
			if strings.TrimSpace(value) != "" {
				lead[key] = strings.TrimSpace(value)
			}
		}
		if len(s.DataNeeded) > 0 {
			lead["data_needed"] = s.DataNeeded
		}
		leads = append(leads, lead)
	}
	if len(leads) == 0 {
		p.logger.Info("hunt lead repair produced no lead covering the TTPs; holding brief for review", evidence.subject)
		return briefYAML, huntLeadRejected
	}

	plan, _ := asStringMap(brief["action_plan"])
	if plan == nil {
		plan = map[string]any{}
	}
	plan["hunt_leads"] = leads
	brief["action_plan"] = plan
	encoded, err := yaml.Marshal(brief)
	if err != nil {
		return briefYAML, huntLeadRejected
	}
	validated, _, err := p.validator.Validate(string(encoded))
	if err != nil || lacksDetectionCoverageYAML(validated) {
		p.logger.Info("hunt lead repair did not validate; holding brief for review", evidence.subject)
		return briefYAML, huntLeadRejected
	}
	return validated, huntLeadAdded
}

func lacksDetectionCoverageYAML(briefYAML string) bool {
	var brief map[string]any
	if err := yaml.Unmarshal([]byte(briefYAML), &brief); err != nil {
		return true
	}
	return lacksDetectionCoverage(brief)
}

// huntLeadRefusedPrompt is the end of a second request for a hunt lead: what
// the fact check refused in the answer to the first, one finding per line. It
// is empty for a first request, which stays as it always was.
func huntLeadRefusedPrompt(refused []string) string {
	if len(refused) == 0 {
		return ""
	}
	lines := make([]string, len(refused))
	for i, finding := range refused {
		lines[i] = "- " + strings.Join(strings.Fields(finding), " ")
	}
	return "\n\n" + huntLeadRefusedHeading + "\nA fact check refused the hunt leads of an earlier answer to this request. Each line gives the field, the reason and, in parentheses, the statement it refused:\n" +
		truncateUTF8(strings.Join(lines, "\n"), maxHuntLeadRefusedLen) +
		"\n\nWrite new hunt leads that leave these statements out and state nothing else the source does not state."
}

// repairMissingHuntLeadGrounded gives a brief its hunt lead while it is
// assembled: written from the item and checked against it. It reports whether
// the brief was changed. Any failure leaves the brief as it was, so the caller
// holds it for review.
func (p *Pipeline) repairMissingHuntLeadGrounded(ctx context.Context, item scraper.RawItem, briefYAML string) (string, bool) {
	repaired, outcome := p.writeGroundedHuntLead(ctx, itemHuntLeadEvidence(item), briefYAML)
	return repaired, outcome == huntLeadAdded
}

// writeGroundedHuntLead writes the hunt lead of a brief and fact-checks it
// against the same evidence. The lead, evidence and data_needed text is
// model-written, so it must not clear the review hold unless it is grounded.
//
// A lead the check refuses is written once more, by a request that names what
// the check refused, and that lead passes the same check or the brief stays as
// it was. The check refused one lead in four, nearly always for one detail the
// writer had added (a process name, a URL path, a version, a log the source
// does not mention), and a repeated request got the same lead and the same
// refusal. There is no third request. Only a refusal is followed by a second
// request: a request or a check that got no usable answer is not.
func (p *Pipeline) writeGroundedHuntLead(ctx context.Context, evidence huntLeadEvidence, briefYAML string) (string, huntLeadOutcome) {
	repaired, refused, outcome := p.huntLeadAttempt(ctx, evidence, briefYAML, nil)
	if refused == nil {
		return repaired, outcome
	}
	p.logger.Info("hunt lead refused by the fact check; writing it once more", evidence.subject, "issues", refused.Issues)
	repaired, refusedAgain, outcome := p.huntLeadAttempt(ctx, evidence, briefYAML, refused)
	switch {
	case outcome == huntLeadAdded:
		p.logger.Info("hunt lead grounded at the second attempt", evidence.subject)
	case refusedAgain != nil:
		p.logger.Info("hunt lead repair not grounded; holding brief for review", evidence.subject, "issues", refusedAgain.Issues)
	}
	return repaired, outcome
}

// huntLeadAttempt writes hunt leads for a brief and fact-checks them. before
// is what the check refused in the attempt before, nil in the first. When the
// check refuses the leads, its result is returned with huntLeadRejected. Every
// other outcome returns no result, and any outcome but huntLeadAdded returns
// the brief as it was.
//
// A lead that still states, word for word, something the check refused before
// is not checked again: a second verdict on the same statement would be a
// second chance for it, not a correction.
func (p *Pipeline) huntLeadAttempt(ctx context.Context, evidence huntLeadEvidence, briefYAML string, before *GroundingResult) (string, *GroundingResult, huntLeadOutcome) {
	var told []string
	if before != nil {
		told = before.Issues
	}
	repaired, outcome := p.writeHuntLead(ctx, evidence, briefYAML, told)
	if outcome != huntLeadAdded {
		return briefYAML, nil, outcome
	}
	if before != nil && huntLeadKeepsRefused(repaired, evidence.url, before.Findings) {
		return briefYAML, before, huntLeadRejected
	}
	result, err := p.grounding.checkClaims(llm.WithCallMetadata(ctx, llm.CallMetadata{Stage: "hunt_lead_grounding"}), evidence.title, evidence.checked, huntLeadGroundingView(repaired, evidence.url))
	if err != nil {
		p.logger.Info("hunt lead repair not grounded; holding brief for review", evidence.subject, "error", err)
		return briefYAML, nil, huntLeadFailure(err)
	}
	if !result.Grounded {
		return briefYAML, result, huntLeadRejected
	}
	return repaired, nil, huntLeadAdded
}

// huntLeadKeepsRefused reports whether the leads of a brief still state, word
// for word, something the fact check refused in the leads written before.
// Quotes are matched against text values only, and a short quote identifies no
// statement, as in keptFlaggedClaims.
func huntLeadKeepsRefused(repairedYAML, itemURL string, refused []GroundingFinding) bool {
	var leads map[string]any
	if err := yaml.Unmarshal([]byte(huntLeadGroundingView(repairedYAML, itemURL)), &leads); err != nil {
		return false
	}
	for _, finding := range refused {
		quote := normalizeForQuote(finding.BriefQuote)
		if len([]rune(quote)) >= minKeptClaimQuote && textValuesContain(leads, quote) {
			return true
		}
	}
	return false
}

// huntLeadGroundingView is the grounding view of the text the repair wrote
// and nothing else: the hunt leads, without their technique.
//
// The brief's title was judged with the whole brief, against the CVE record as
// well as the item. Shown here, it was judged a second time against the item's
// text alone, and a sound lead was thrown away because the title names a
// vendor that only the record names. A lead's technique is the model's choice
// among the brief's own techniques, and code refuses any other. Shown here, the
// brief's mapping was disputed a second time, without the evidence the brief
// gives for it. Which of the brief's techniques a lead is filed under is not
// judged by any check.
//
// The rest of the enriched brief carries fields the pipeline added
// deterministically (CVE data, references, severity), which are not in the
// source text and would fail a whole-brief check even though the repair did
// not write them.
func huntLeadGroundingView(repairedYAML, itemURL string) string {
	var brief map[string]any
	if err := yaml.Unmarshal([]byte(repairedYAML), &brief); err != nil || brief == nil {
		return groundingView(repairedYAML, itemURL)
	}
	plan, _ := asStringMap(brief["action_plan"])
	var leads []any
	for _, entry := range yamlAnyList(plan["hunt_leads"]) {
		if lead, ok := asStringMap(entry); ok {
			delete(lead, "technique_id")
			entry = lead
		}
		leads = append(leads, entry)
	}
	out, err := yaml.Marshal(map[string]any{"action_plan": map[string]any{"hunt_leads": leads}})
	if err != nil {
		return groundingView(repairedYAML, itemURL)
	}
	return string(out)
}
