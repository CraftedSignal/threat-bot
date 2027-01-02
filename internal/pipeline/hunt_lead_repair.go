package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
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
	// That part lists at most maxHuntLeadRefusals findings and as many refused
	// statements, each cut to maxHuntLeadRefusalLen bytes: the check's findings
	// are model-written.
	maxHuntLeadRefusals   = 8
	maxHuntLeadRefusalLen = 600
)

// refusedHuntLead is what the fact check refused in the hunt leads of one
// answer.
type refusedHuntLead struct {
	findings   []string // the findings of the check, as its Issues give them
	statements []refusedStatement
}

// refusedStatement is something those hunt leads stated and the check quoted
// in a finding.
type refusedStatement struct {
	text string // as the lead writer is told it
	// words are its letters and digits (normalizeTitleText), by which it is
	// found again however it is quoted, wrapped or punctuated.
	words string
}

// newRefusedHuntLead keeps the findings of a check that refused the hunt leads
// of a brief, and the statements it refused: what the check quoted of one
// thing a lead states (its lead, its evidence, an entry of the data it needs).
//
// The check quotes the YAML it was shown, so a quote is read line by line, and
// a line without the list marker and the key that may stand before the words
// of a value (see leadQuoteLine). What is left names a statement when one
// value of the leads holds it as whole words. Anything else names none: the
// check sometimes quotes the source, or puts words of its own into the quote.
func newRefusedHuntLead(briefYAML string, check *GroundingResult) *refusedHuntLead {
	refused := &refusedHuntLead{findings: check.Issues}
	stated := huntLeadWords(briefYAML)
	for _, quote := range check.Quotes {
		for _, line := range strings.Split(quote, "\n") {
			quoted := leadQuoteLine.FindStringSubmatch(line)
			if slices.Contains(huntLeadLabels, quoted[1]) {
				continue
			}
			text := strings.TrimSpace(quoted[2])
			words := normalizeTitleText(text)
			if anyHasWords(stated, words) && !slices.ContainsFunc(refused.statements, func(s refusedStatement) bool { return s.words == words }) {
				refused.statements = append(refused.statements, refusedStatement{text: text, words: words})
			}
		}
	}
	return refused
}

// huntLeadLabels are the keys of a hunt lead whose value is a word of a list,
// or a technique of the brief: writeHuntLead keeps nothing else there. They
// state nothing, so what the check quotes of them is no statement.
var huntLeadLabels = []string{"priority", "confidence", "disposition", "technique_id"}

// huntLeadSchema is the brief schema of one hunt lead. It names the list each
// label is picked from, for the lead writer, which answers without a schema.
var huntLeadSchema = llm.MustSchemaOf[generatedHuntLead]()

// leadQuoteLine splits a line of the YAML of hunt leads into the key it starts
// with, if any, and what follows the key: the words of a value.
var leadQuoteLine = regexp.MustCompile(`^\s*(?:-\s+)?(?:(action_plan|hunt_leads|lead|evidence|data_needed|` + strings.Join(huntLeadLabels, "|") + `):)?(.*)$`)

// repeatedIn reports whether the hunt leads of a brief state again something
// the check refused.
func (r *refusedHuntLead) repeatedIn(briefYAML string) bool {
	stated := huntLeadWords(briefYAML)
	return slices.ContainsFunc(r.statements, func(s refusedStatement) bool { return anyHasWords(stated, s.words) })
}

// anyHasWords reports whether one of the texts holds words in their order and
// as whole words: "version 3 5 4" is not in "version 3 5 40", and words that
// end one text and start the next are in neither. All are in the form
// normalizeTitleText gives.
func anyHasWords(texts []string, words string) bool {
	return words != "" && slices.ContainsFunc(texts, func(text string) bool {
		return strings.Contains(" "+text+" ", " "+words+" ")
	})
}

// huntLeadWords are what the hunt leads of a brief state in words of their
// own, each by its letters and digits (normalizeTitleText): every lead, its
// evidence and every entry of the data it needs.
func huntLeadWords(briefYAML string) []string {
	var brief map[string]any
	if err := yaml.Unmarshal([]byte(briefYAML), &brief); err != nil {
		return nil
	}
	plan, _ := asStringMap(brief["action_plan"])
	var stated []string
	for _, entry := range yamlAnyList(plan["hunt_leads"]) {
		lead, ok := asStringMap(entry)
		if !ok {
			continue
		}
		values := append([]any{lead["lead"], lead["evidence"]}, yamlAnyList(lead["data_needed"])...)
		for _, value := range values {
			stated = append(stated, normalizeTitleText(publicationString(value)))
		}
	}
	return stated
}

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
	return huntLeadEvidence{subject: slog.String("source_id", item.SourceID), title: item.Title, written: modelArticle(item), checked: checkedSource(item), url: item.URL}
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
// evidence. refused is what the fact check refused in the answer to the same
// request before, and nil for the first request. Any outcome but huntLeadAdded
// returns the brief as it was.
func (p *Pipeline) writeHuntLead(ctx context.Context, evidence huntLeadEvidence, briefYAML string, refused *refusedHuntLead) (string, huntLeadOutcome) {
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
	prompt += refused.prompt()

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
		if evidence := strings.TrimSpace(s.Evidence); evidence != "" {
			lead["evidence"] = evidence
		}
		// A label is kept as a word of its list. Any other text there would
		// be a statement of the model that no reader takes for one.
		for key, value := range map[string]string{"priority": s.Priority, "confidence": s.Confidence, "disposition": s.Disposition} {
			if label := strings.ToLower(strings.TrimSpace(value)); slices.Contains(huntLeadSchema.Properties[key].Enum, label) {
				lead[key] = label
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

// prompt is the end of a second request for a hunt lead: the findings of the
// fact check on the answer to the first, and the statements it refused. It is
// empty for a first request, which stays as it always was.
func (r *refusedHuntLead) prompt() string {
	if r == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n" + huntLeadRefusedHeading + "\nA fact check refused the hunt leads of an earlier answer to this request. Its findings, each a field and the reason:\n")
	writeRefusals(&b, r.findings)
	if len(r.statements) > 0 {
		b.WriteString("\nStatements of that answer it refused:\n")
		texts := make([]string, len(r.statements))
		for i, statement := range r.statements {
			texts[i] = statement.text
		}
		writeRefusals(&b, texts)
	}
	b.WriteString("\nWrite new hunt leads that do not repeat what was refused and state nothing else the source does not state.")
	return b.String()
}

// writeRefusals lists what a fact check refused: each entry on one line of its
// own and cut to a bound, and after maxHuntLeadRefusals of them how many more
// there are. An entry is model-written and may hold line breaks, which would
// otherwise start a part of the request of their own.
func writeRefusals(b *strings.Builder, entries []string) {
	for i, entry := range entries {
		if i == maxHuntLeadRefusals {
			fmt.Fprintf(b, "- and %d more\n", len(entries)-i)
			return
		}
		b.WriteString("- " + truncateUTF8(strings.Join(strings.Fields(entry), " "), maxHuntLeadRefusalLen) + "\n")
	}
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
// Any outcome but huntLeadAdded returns the brief as it was.
//
// A lead the check refuses is written once more, by a request that names what
// the check refused, and that lead passes the same check or the brief stays as
// it was. The check refused one lead in four, nearly always for one detail the
// writer had added (a process name, a URL path, a version, a log the source
// does not mention), and a repeated request got the same lead and the same
// refusal. There is no third request. Only a refusal is followed by a second
// request: a request or a check that got no usable answer is not.
//
// A second lead that states again something the check refused is not checked
// again: a second verdict on the same statement would be a second chance for
// it, not a correction. What counts as the same statement is what the check
// quoted of one thing the first lead states (see newRefusedHuntLead), found
// by its letters and digits. This is a guard against the plain repeat, not a
// second fact check: the same thing said in other words is for the check to
// judge, and so is a statement the check refused without quoting it, or
// quoted in a form that is not read here.
//
// Each call that leaves the brief without a lead logs one line that ends in
// "holding brief for review", and says there what stopped it.
func (p *Pipeline) writeGroundedHuntLead(ctx context.Context, evidence huntLeadEvidence, briefYAML string) (string, huntLeadOutcome) {
	first, outcome := p.writeHuntLead(ctx, evidence, briefYAML, nil)
	if outcome != huntLeadAdded {
		return briefYAML, outcome
	}
	refused, outcome := p.checkHuntLead(ctx, evidence, first)
	if outcome == huntLeadAdded {
		return first, huntLeadAdded
	}
	if refused == nil {
		return briefYAML, outcome
	}
	if p.paidAdmissionClosed() {
		// The second request waits for a later attempt: this one got no final
		// answer, so it is not the attempt of its build.
		p.logger.Info("hunt lead repair not grounded; holding brief for review", evidence.subject, "issues", refused.findings)
		return briefYAML, huntLeadUnanswered
	}

	p.logger.Info("hunt lead refused by the fact check; writing it once more", evidence.subject, "issues", refused.findings)
	second, outcome := p.writeHuntLead(ctx, evidence, briefYAML, refused)
	if outcome != huntLeadAdded {
		return briefYAML, outcome
	}
	if refused.repeatedIn(second) {
		p.logger.Info("hunt lead repair not grounded; holding brief for review", evidence.subject, "issues", refused.findings, "repeated", true)
		return briefYAML, huntLeadRejected
	}
	refusedAgain, outcome := p.checkHuntLead(ctx, evidence, second)
	if outcome == huntLeadAdded {
		p.logger.Info("hunt lead grounded at the second attempt", evidence.subject)
		return second, huntLeadAdded
	}
	if refusedAgain != nil {
		p.logger.Info("hunt lead repair not grounded; holding brief for review", evidence.subject, "issues", refusedAgain.findings)
	}
	return briefYAML, outcome
}

// checkHuntLead fact-checks the hunt leads of a brief against the evidence
// they were written from. A refusal returns what the check refused, with
// huntLeadRejected. A check that got no usable answer returns nothing refused.
func (p *Pipeline) checkHuntLead(ctx context.Context, evidence huntLeadEvidence, briefYAML string) (*refusedHuntLead, huntLeadOutcome) {
	result, err := p.grounding.checkClaims(llm.WithCallMetadata(ctx, llm.CallMetadata{Stage: "hunt_lead_grounding"}), evidence.title, evidence.checked, huntLeadGroundingView(briefYAML, evidence.url))
	if err != nil {
		p.logger.Info("hunt lead repair not grounded; holding brief for review", evidence.subject, "error", err)
		return nil, huntLeadFailure(err)
	}
	if !result.Grounded {
		return newRefusedHuntLead(briefYAML, result), huntLeadRejected
	}
	return nil, huntLeadAdded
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
