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

// writeHuntLead makes one attempt to give a brief that names TTPs but has no
// rule or hunt lead a hunt lead covering them, written from the evidence. Any
// outcome but huntLeadAdded returns the brief as it was.
func (p *Pipeline) writeHuntLead(ctx context.Context, evidence huntLeadEvidence, briefYAML string) (string, huntLeadOutcome) {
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

// repairMissingHuntLeadGrounded makes the one attempt a brief gets while it is
// assembled: a hunt lead written from the item and checked against it. It
// reports whether the brief was changed. Any failure leaves the brief as it
// was, so the caller holds it for review.
func (p *Pipeline) repairMissingHuntLeadGrounded(ctx context.Context, item scraper.RawItem, briefYAML string) (string, bool) {
	repaired, outcome := p.writeGroundedHuntLead(ctx, itemHuntLeadEvidence(item), briefYAML)
	return repaired, outcome == huntLeadAdded
}

// writeGroundedHuntLead is writeHuntLead plus a grounding check of the lead
// against the same evidence. The lead, evidence and data_needed text is
// model-written, so it must not clear the review hold unless it is grounded.
// When the check fails or errors, the brief is returned exactly as it was.
func (p *Pipeline) writeGroundedHuntLead(ctx context.Context, evidence huntLeadEvidence, briefYAML string) (string, huntLeadOutcome) {
	repaired, outcome := p.writeHuntLead(ctx, evidence, briefYAML)
	if outcome != huntLeadAdded {
		return briefYAML, outcome
	}
	result, err := p.grounding.checkClaims(llm.WithCallMetadata(ctx, llm.CallMetadata{Stage: "hunt_lead_grounding"}), evidence.title, evidence.checked, huntLeadGroundingView(repaired, evidence.url))
	if err != nil || !result.Grounded {
		var issues []string
		if result != nil {
			issues = result.Issues
		}
		p.logger.Info("hunt lead repair not grounded; holding brief for review", evidence.subject, "error", err, "issues", issues)
		if err != nil {
			return briefYAML, huntLeadFailure(err)
		}
		return briefYAML, huntLeadRejected
	}
	return repaired, huntLeadAdded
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
