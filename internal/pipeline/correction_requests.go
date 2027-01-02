package pipeline

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/pkg/publicfeed"
)

// publicationRequests puts an objection of the publication checks to the
// writer, who can settle it by correcting the text. What the checks find in the
// record itself, such as its dates or vendors, is not among them.
var publicationRequests = map[string]string{
	publicfeed.MissingResponse: "publication check: the brief recommends no concrete step. Add a Recommendation section to the content with the fixed release, patch, mitigation or workaround that the source states. If the source states none, say so and tell the reader to check the vendor's advisories for a fix. Invent no fix, version or workaround.",
	publicfeed.ScoreOnlyImpact: "publication check: the impact section only repeats a score. Say what the source states about the consequences, or that it gives no details.",
}

// withCorrectionRequests adds to an initial check what its correction can settle
// along with the findings: the omissions the checker could not show in the
// source, and what the publication checks would set the finished brief aside
// for. They read the brief last, when no correction follows any more, so the
// writer never heard of their objection. An accepted brief is corrected for
// them once: after an earlier correction, as asked records, they are repeated
// only along with findings.
func withCorrectionRequests(checked *GroundingResult, briefYAML string, asked []string) *GroundingResult {
	if checked.Grounded && len(asked) > 0 {
		return checked
	}
	requests := slices.Clone(checked.Unproven)
	for _, issue := range ValidatePublicationConsistency(briefYAML) {
		if request, ok := publicationRequests[issue]; ok {
			requests = append(requests, request)
		}
	}
	extended := *checked
	extended.Issues = slices.Clone(checked.Issues)
	for _, request := range requests {
		// A round that is taken up again has its requests among the saved issues.
		if slices.Contains(checked.Issues, request) {
			continue
		}
		extended.Issues, extended.Grounded = append(extended.Issues, request), false
	}
	return &extended
}

// acceptedBrief is a brief as its fact check accepted it, kept while a
// correction is under way that the check did not call for.
type acceptedBrief struct {
	BriefYAML          string
	DoSSeverityWitness *dosSeverityWitness `yaml:",omitempty"`
	InputDigest        string              // of everything the check read
	SourceDigest       string              // of the same without the CVE records
}

// rememberAccepted keeps the brief of the state as the one its check accepted.
func (p *Pipeline) rememberAccepted(state *processingCandidate) {
	state.Accepted = &acceptedBrief{BriefYAML: state.BriefYAML, DoSSeverityWitness: state.DoSSeverityWitness,
		InputDigest: p.groundingInputDigest(*state), SourceDigest: p.sourceDigest(*state)}
}

func (p *Pipeline) sourceDigest(state processingCandidate) string {
	return p.groundingDigestWith(state, checkedSource(sploitusGroundingItem(state.Item)))
}

// withAccepted is the candidate as it was when its check accepted the brief.
func (s processingCandidate) withAccepted() processingCandidate {
	s.BriefYAML, s.DoSSeverityWitness = s.Accepted.BriefYAML, s.Accepted.DoSSeverityWitness
	return s
}

// acceptedStands reports whether the accepted brief may take the place of its
// correction, and forgets it if not. It may while the evidence is what it was
// checked against and the check of the correction, if there was one, refused
// only what the correction had added.
func (p *Pipeline) acceptedStands(ctx context.Context, state *processingCandidate, refused *GroundingResult) bool {
	if state.Accepted == nil {
		return false
	}
	accepted := state.withAccepted()
	unchanged := func() bool { return p.groundingInputDigest(accepted) == state.Accepted.InputDigest }
	// A CVE record that does not answer right now is not changed evidence.
	stands := p.sourceDigest(accepted) == state.Accepted.SourceDigest &&
		(unchanged() || p.refreshHeldGroundingEvidence(ctx, accepted) != nil || unchanged())
	if stands && refused != nil {
		stands = keepsEveryClaim(accepted.BriefYAML, state.BriefYAML, state.Item.URL)
		said := normalizeForQuote(accepted.BriefYAML)
		for _, issue := range refused.Issues {
			added := slices.ContainsFunc(refused.Findings, func(f GroundingFinding) bool {
				quote := normalizeForQuote(f.BriefQuote)
				return f.Issue == issue && f.Kind == groundingKindUnsupported && len([]rune(quote)) >= minKeptClaimQuote && !strings.Contains(said, quote) &&
					len(keptFlaggedClaims(state.BriefYAML, accepted.BriefYAML, state.Item.URL, []GroundingFinding{f}, nil)) == 0
			})
			stands = stands && added
		}
	}
	if !stands {
		state.Accepted = nil
	}
	return stands
}

// keepsEveryClaim reports whether the corrected brief still says all that the
// earlier one says, word for word and in the same order. If not, a claim that
// looks new can be an earlier one in other words.
func keepsEveryClaim(beforeYAML, afterYAML, itemURL string) bool {
	before, after := parseBriefFrontmatter(groundingView(beforeYAML, itemURL)), parseBriefFrontmatter(groundingView(afterYAML, itemURL))
	for _, field := range repairClaimFields {
		rest := statements(after[field])
		for _, statement := range statements(before[field]) {
			i := slices.Index(rest, statement)
			if i < 0 {
				return false
			}
			rest = rest[i+1:]
		}
	}
	return true
}

// statements lists what v says: the normalized sentences of its text, and its
// keys and other values.
func statements(v any) []string {
	var all []string
	switch value := v.(type) {
	case nil:
	case string:
		for line := range strings.Lines(value) {
			for sentence := range strings.SplitSeq(normalizeForQuote(line), ". ") {
				if sentence = strings.TrimSuffix(sentence, "."); sentence != "" {
					all = append(all, sentence)
				}
			}
		}
	case []any:
		for _, item := range value {
			all = append(all, statements(item)...)
		}
	case map[string]any:
		for _, key := range slices.Sorted(maps.Keys(value)) {
			all = append(append(all, key+":"), statements(value[key])...)
		}
	default:
		all = append(all, fmt.Sprint(value))
	}
	return all
}

// keepAcceptedBrief ends a requested correction that came to nothing with the
// brief its fact check accepted: a request is no reason to lose the brief. The
// caller has asked acceptedStands.
func (p *Pipeline) keepAcceptedBrief(ctx context.Context, key string, state *processingCandidate, validationNotes []string, why string) error {
	*state = state.withAccepted()
	p.logger.Info("requested correction came to nothing; keeping the accepted brief", "source_id", state.Item.SourceID, "why", why)
	return p.acceptCandidate(ctx, key, state, validationNotes)
}

// uncheckable reports whether a failed check of a requested correction ends it:
// the answer was unusable, or no attempt is left.
func (p *Pipeline) uncheckable(err error, attempts int) bool {
	var contract *omissionEvidenceContractError
	return errors.As(err, &contract) || attempts >= p.maxGroundingAttempts
}

// acceptCandidate records that the brief passed its fact check, and finishes it.
func (p *Pipeline) acceptCandidate(ctx context.Context, key string, state *processingCandidate, validationNotes []string) error {
	state.groundingPassed(state.BriefYAML)
	state.GroundingAcceptedDigest = p.acceptedGroundingDigest(*state)
	state.GroundingValidationNotes = append([]string(nil), validationNotes...)
	if err := p.saveCandidate(key, *state, time.Time{}); err != nil {
		return err
	}
	if err := p.checkPaidAdmission(); err != nil {
		return err
	}
	if err := p.candidateClearGrounding(*state); err != nil {
		return fmt.Errorf("clearing grounding attempts: %w", err)
	}
	if err := p.candidateEvent(*state, key, "grounding", "accepted"); err != nil {
		return err
	}
	return p.finishGroundedCandidate(ctx, key, *state, validationNotes)
}
