package pipeline

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/craftedsignal/threat-bot/internal/llm"
)

// A reference is minted only from the source that the checker sees, and only
// for target bindings accepted by the existing quote/identity validator.
// Selecting it never lets model-generated text become evidence.
type scopedGroundingEvidence struct {
	ID       string   `json:"id"`
	Subjects []string `json:"subjects"`
	Quote    string   `json:"quote"`
}

// The catalogue supplements the full source; cap all serialized metadata so
// long registry entries cannot multiply checker input tokens. Unlisted source
// facts can still use the existing fully validated verbatim-quote path.
const maxOmissionReferenceBytes = 6000

// maxOmissionQuote bounds one quoted passage, in bytes.
const maxOmissionQuote = 4000

var evidenceSentenceEnd = regexp.MustCompile(`[.!?](?:[ \t]+|$)`)

func scopedOmissionEvidence(source, brief string) []scopedGroundingEvidence {
	scope := newOmissionScope(source, brief)
	names := materialOmissionSubjects(brief)
	subjects := make([]omissionSubject, len(names))
	for i, name := range names {
		subjects[i] = newOmissionSubject(name)
	}
	refs := []scopedGroundingEvidence{}
	seen := map[string]bool{}
	referenceBytes := 2 // JSON array brackets
	add := func(quote string) {
		quote = strings.TrimSpace(quote)
		key := normalizeForQuote(quote)
		if key == "" || seen[key] || len(quote) > maxOmissionQuote {
			return
		}
		seen[key] = true
		evidence := scope.quote(quote)
		if evidence.otherCVE {
			return // it is no evidence for any subject
		}
		var eligible []string
		for i, subject := range subjects {
			if scope.check(evidence, subject) == nil {
				eligible = append(eligible, names[i])
			}
		}
		if len(eligible) > 0 {
			digest := sha256.Sum256([]byte(quote))
			ref := scopedGroundingEvidence{ID: fmt.Sprintf("src-%x", digest[:8]), Subjects: eligible, Quote: quote}
			encoded, _ := json.Marshal(ref)
			if referenceBytes+len(encoded)+1 > maxOmissionReferenceBytes {
				return
			}
			referenceBytes += len(encoded) + 1
			refs = append(refs, ref)
		}
	}
	for _, line := range strings.Split(scope.source, "\n") {
		var fact cnaSourceFact
		if json.Unmarshal([]byte(line), &fact) == nil && fact.CVEID != "" {
			// The decoded text alone can be identical across CVEs and may not
			// repeat its record identity. Keep the full scoped field through
			// reference deduplication and the downstream repair instruction.
			add(line)
			continue
		}
		start := 0
		for _, end := range evidenceSentenceEnd.FindAllStringIndex(line, -1) {
			add(line[start:end[1]])
			start = end[1]
		}
		add(line[start:])
		// A whole paragraph can carry the subject in an earlier sentence. Retain
		// that attribution option, but never combine disconnected source passages.
		add(line)
	}
	return refs
}

func omissionEvidencePrompt(refs []scopedGroundingEvidence) string {
	data, _ := json.Marshal(refs)
	return "\n\n## Scoped source evidence (JSON)\n" + string(data)
}

const omissionQuoteBinding = "__quote__"

func canonicalOmissionSubject(subject string, subjects []string) (string, bool) {
	if id := normalizeCVEID(subject); id != "" {
		for _, candidate := range subjects {
			if normalizeCVEID(candidate) == id {
				return candidate, true
			}
		}
		return "", false
	}
	key := scopeProductKey(subject)
	if key == "" {
		return "", false
	}
	for _, candidate := range subjects {
		if scopeProductKey(candidate) == key {
			return candidate, true
		}
	}
	return "", false
}

// omissionEvidenceBindings represents a target and reference as one schema
// choice. A plain source_evidence_id enum permits the model to pair a valid
// reference for one product with a different eligible product. When the
// original target is eligible, keep the repair bound to it; only malformed
// original targets may be corrected to another brief target.
func omissionEvidenceBindings(issueSubjects, subjects []string, refs []scopedGroundingEvidence) []string {
	choices := []string{omissionQuoteBinding}
	seen := map[string]bool{omissionQuoteBinding: true}
	usedBytes := len(omissionQuoteBinding)
	const maxBindingBytes = 2 * maxOmissionReferenceBytes
	for _, originalSubject := range issueSubjects {
		eligible := subjects
		if canonical, ok := canonicalOmissionSubject(originalSubject, subjects); ok {
			eligible = []string{canonical}
		}
		for _, ref := range refs {
			for _, subject := range eligible {
				if !containsString(ref.Subjects, subject) {
					continue
				}
				encoded, _ := json.Marshal([]string{subject, ref.ID})
				choice := string(encoded)
				if seen[choice] || usedBytes+len(choice) > maxBindingBytes {
					continue
				}
				choices = append(choices, choice)
				seen[choice] = true
				usedBytes += len(choice)
			}
		}
	}
	return choices
}

func resolveMaterialOmission(issue groundingIssue, source, brief string, refs []scopedGroundingEvidence) (groundingIssue, error) {
	if issue.SourceEvidenceID != "" {
		found := false
		for _, ref := range refs {
			if ref.ID != issue.SourceEvidenceID {
				continue
			}
			if !containsString(ref.Subjects, issue.Subject) {
				return issue, omissionEvidenceValidationError{"reference_not_bound", "material omission reference does not bind its selected target"}
			}
			issue.SourceQuote = ref.Quote
			found = true
			break
		}
		if !found {
			return issue, omissionEvidenceValidationError{"unknown_reference", "material omission has an unknown source evidence reference"}
		}
	}
	scope, subject := newOmissionScope(source, brief), newOmissionSubject(issue.Subject)
	quote := scope.quote(issue.SourceQuote)
	if err := scope.check(quote, subject); err != nil {
		return issue, err
	}
	if issue.SourceEvidenceID != "" || quote.structured || quote.inProse {
		return issue, nil
	}
	// Decoded text fields are accepted for provider fidelity, but they cannot
	// discard the identity that made them eligible. Bind an unambiguous field
	// back to its complete source record before forming a repair instruction.
	var scopedQuote string
	seen := map[cnaSourceFact]bool{}
	for _, line := range strings.Split(scope.source, "\n") {
		var fact cnaSourceFact
		if json.Unmarshal([]byte(line), &fact) != nil || fact.CVEID == "" || normalizeForQuote(fact.Text) != quote.text || seen[fact] {
			continue
		}
		if !scope.quote(line).recordedFor(subject) {
			continue
		}
		seen[fact] = true
		if scopedQuote != "" {
			return issue, omissionEvidenceValidationError{"ambiguous_scoped_quote", "material omission decoded quote matches multiple scoped primary records; select a scoped source evidence reference"}
		}
		scopedQuote = line
	}
	if scopedQuote != "" {
		issue.SourceQuote = scopedQuote
		return issue, validateMaterialOmission(issue, source, brief)
	}
	return issue, nil
}

// This is a deterministic output-contract failure, not a provider outage or
// a factual verdict. Its digest covers the entire request and evidence,
// including source past the checker truncation boundary. The candidate adds
// configured model and policy identity before persisting the hold.
type omissionEvidenceValidationError struct{ code, message string }

func (e omissionEvidenceValidationError) Error() string               { return e.message }
func (e omissionEvidenceValidationError) EvidenceFailureCode() string { return e.code }

type omissionEvidenceContractError struct{ Digest, Detail, Reason, Subcode string }

func (e *omissionEvidenceContractError) Error() string         { return e.Detail }
func (e *omissionEvidenceContractError) FailureKind() string   { return "omission_evidence_contract" }
func (e *omissionEvidenceContractError) RequestDigest() string { return e.Digest }

// ReasonCode returns only fixed labels, never provider or source content.
func (e *omissionEvidenceContractError) ReasonCode() string {
	switch e.Reason {
	case "no_eligible_target", "correction_count_mismatch", "target_changed", "invalid_binding", "reference_outside_target", "invalid_corrected_evidence":
		return e.Reason
	default:
		return "unknown"
	}
}

// EvidenceDetailCode never returns source or provider text.
func (e *omissionEvidenceContractError) EvidenceDetailCode() string {
	switch e.Subcode {
	case "reference_not_bound", "unknown_reference", "ambiguous_scoped_quote", "missing_or_overlong_quote_or_subject", "subject_not_target", "quote_not_scoped_or_verbatim", "quote_other_cve":
		return e.Subcode
	default:
		return "unknown"
	}
}

func groundingRequestDigest(title, content, brief, prompt, system string, schema *llm.Schema) string {
	data, _ := json.Marshal([]any{title, content, brief, prompt, system, schema, materialOmissionEvidenceSystem, llm.MustSchemaOf[materialOmissionEvidenceReport](), processingPolicyVersion})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
