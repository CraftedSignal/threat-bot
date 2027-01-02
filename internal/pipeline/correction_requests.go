package pipeline

import (
	"context"
	"errors"
	"fmt"
	"slices"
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
}

// keepAcceptedBrief ends a requested correction that came to nothing with the
// brief its fact check accepted: a request is no reason to lose the brief.
func (p *Pipeline) keepAcceptedBrief(ctx context.Context, key string, state *processingCandidate, validationNotes []string, why string) error {
	state.BriefYAML, state.DoSSeverityWitness = state.Accepted.BriefYAML, state.Accepted.DoSSeverityWitness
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
