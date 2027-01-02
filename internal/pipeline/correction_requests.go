package pipeline

import (
	"slices"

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
// writer never heard of their objection. A request that an earlier correction
// was given, as asked records, is repeated only along with findings: it is not
// worth a second correction of its own.
func withCorrectionRequests(checked *GroundingResult, briefYAML string, asked []string) *GroundingResult {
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
		if slices.Contains(checked.Issues, request) || checked.Grounded && slices.Contains(asked, groundingIssueIdentity(request)) {
			continue
		}
		extended.Issues, extended.Grounded = append(extended.Issues, request), false
	}
	return &extended
}
