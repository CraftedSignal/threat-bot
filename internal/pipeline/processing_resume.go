package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// Increment when source interpretation, prompts or validation semantics change.
const processingPolicyVersion = "evidence-quality-2026-11-15-v5"

// Changes to the finding-evidence contract require a fresh grounding check,
// but do not invalidate the separately validated and paid-for assembly.
const groundingFindingPolicyVersion = "source-evidence-v2"

// Values of processingCandidate.GroundingReview.
const (
	// reviewDue: the correction did not settle what the first model disputes,
	// so only the second opinion may accept the brief.
	reviewDue = "due"
	// reviewDone: the second opinion named the saved Issues.
	reviewDone = "done"
)

type processingCandidate struct {
	owner              candidatePersistence
	Stage              string
	PolicyKey          string
	EvidenceKey        string
	AttemptID          string
	Item               scraper.RawItem
	Extraction         *ExtractionResult
	PreCVEs            []string
	Score, Confidence  float64
	BriefYAML          string
	DoSSeverityWitness *dosSeverityWitness `yaml:",omitempty"`
	Issues             []string
	// Structured findings are reusable only for the exact checked input.
	GroundingFindings       []GroundingFinding `yaml:",omitempty"`
	GroundingFindingsDigest string             `yaml:",omitempty"`
	GroundingFindingPolicy  string
	// An accepted factual check is retained separately from finalization.
	// Publication/merge outages must not buy another check of identical input.
	GroundingAcceptedDigest  string   `yaml:",omitempty"`
	GroundingValidationNotes []string `yaml:",omitempty"`
	FinalizationAttempts     int      `yaml:",omitempty"`
	GroundingIssueHistory    []string
	// GroundingReview is what the second opinion has to do with this brief:
	// reviewDue, reviewDone or nothing.
	GroundingReview string `yaml:",omitempty"`
	// Identities of the findings a repair was already asked to fix. A finding
	// that survives its repair is not repaired again; one a re-check raises
	// for the first time is. Empty in checkpoints written before this record
	// existed.
	GroundingRepairedIssues []string `yaml:",omitempty"`
	// Accepted is set during a correction that the fact check did not call for.
	Accepted              *acceptedBrief `yaml:",omitempty"`
	GroundingAttemptCount int
	// An admission deferral resumes this exact reserved round, including when
	// an earlier transport attempt may already have incurred cost. Never refund
	// an ambiguous request or reserve another round merely to resume it.
	GroundingDeferredReservation string `yaml:",omitempty"`
	GroundingDeferredStage       string `yaml:",omitempty"`
	// The checker input excludes verifier bookkeeping. Legacy scopes retain the
	// old full digest only to recover an exact existing paid association.
	GroundingDeferredInputDigest string `yaml:",omitempty"`
	GroundingDeferredScopeDigest string `yaml:",omitempty"`
	GroundingDeferredLegacy      bool   `yaml:",omitempty"`
	RuleRepairReservation        string `yaml:",omitempty"`
	// RulesChecked is set once the rules of this brief are written, tested and
	// repaired. What is wrong with them after that stays as it is: later rounds
	// would buy the same repairs again.
	RulesChecked           bool `yaml:",omitempty"`
	MergeBatchPending      bool `yaml:",omitempty"`
	GroundingRecheckFailed bool
	// Retains the need to check sanitized Sploitus evidence across restarts.
	SploitusPoCRecheckPending bool `yaml:",omitempty"`
	CNAEndpointRecheckPending bool `yaml:",omitempty"`
	RebuildDraftID            string
	ReviewHold                bool
	MergeDraftID              string
	MergeTargetKey            string
	// Bump the digest contract whenever merge grounding transport or validation changes.
	MergeRejectedDigest       string            `yaml:",omitempty"`
	MergeOriginalExtraction   *ExtractionResult `yaml:",omitempty"`
	MergeReviewEvidence       string            `yaml:",omitempty"`
	MergeReviewDuplicate      string            `yaml:",omitempty"`
	MergeAttempts             int
	GroundingContractRecovery *groundingContractRecovery `yaml:",omitempty"`
	GroundingFailure          *processingGroundingFailure
	ClaimAssessment           *processingClaimAssessment
	RefreshRetries            map[string]time.Time
	RefreshRetryAttempts      map[string]int
	// PinnedInput is the evidence revision of the source input for which Item
	// holds a complete refresh. That evidence is reused until the source input
	// itself changes. Empty means incomplete or written before pinning existed.
	PinnedInput string `yaml:",omitempty"`
	// Writing is set while the brief or its rules are still to be written.
	Writing *briefWriting `yaml:",omitempty"`
	// QualityRetry marks a recent critical disclosure retained after a low
	// quality score. It carries no paid work; it only holds a retry deadline.
	QualityRetry         bool `yaml:",omitempty"`
	QualityRetryAttempts int  `yaml:",omitempty"`
	// An older paid candidate is preserved for editorial inspection when a
	// newer input or policy supersedes it before a revision hold is created.
	PreviousReviewCheckpoint string            `yaml:",omitempty"`
	SupersededReviewInputs   []scraper.RawItem `yaml:",omitempty"`
}

// groundingPassed clears what the grounding rounds recorded once the brief
// has passed its check, so a later check of the same candidate starts clean.
func (s *processingCandidate) groundingPassed(briefYAML string) {
	s.Issues = nil
	s.GroundingFindings, s.GroundingFindingsDigest = nil, ""
	s.GroundingIssueHistory = nil
	s.GroundingReview = ""
	s.GroundingRepairedIssues = nil
	s.Accepted = nil
	s.GroundingAttemptCount = 0
	s.GroundingContractRecovery = nil
	s.clearDeferredGrounding()
	s.GroundingRecheckFailed = false
	s.SploitusPoCRecheckPending = false
	s.CNAEndpointRecheckPending = false
	s.BriefYAML = briefYAML
}

func (s *processingCandidate) clearDeferredGrounding() {
	s.GroundingDeferredReservation, s.GroundingDeferredStage = "", ""
	s.clearGroundingRequest()
}

func (s *processingCandidate) clearGroundingRequest() {
	s.GroundingDeferredInputDigest, s.GroundingDeferredScopeDigest = "", ""
	s.GroundingDeferredLegacy = false
}

// trackGroundingIssueCycle records stable identities for rejected grounding
// findings. Missing-fact findings are keyed by field and subject so harmless
// changes to version prose do not buy another repair cycle. Other findings
// use their normalized full text, avoiding subject guesses while still stopping
// exact repeated rejections.
func trackGroundingIssueCycle(history, issues []string) ([]string, bool) {
	seen := make(map[string]struct{}, len(history))
	for _, identity := range history {
		seen[identity] = struct{}{}
	}
	next := append([]string(nil), history...)
	repeated := false
	for _, issue := range issues {
		identity := groundingIssueIdentity(issue)
		if identity == "" {
			continue
		}
		if _, ok := seen[identity]; ok {
			repeated = true
			continue
		}
		seen[identity] = struct{}{}
		next = append(next, identity)
	}
	return next, repeated
}

func groundingIssueIdentity(issue string) string {
	issue = strings.ToLower(strings.Join(strings.Fields(issue), " "))
	field, detail, hasField := strings.Cut(issue, ":")
	const marker = "missing source-supported fact for "
	if hasField {
		if _, subjectAndReason, ok := strings.Cut(strings.TrimSpace(detail), marker); ok {
			subject, _, _ := strings.Cut(subjectAndReason, ":")
			if versionDetail := strings.Index(subject, " ("); versionDetail >= 0 {
				qualifier := strings.TrimSpace(subject[versionDetail+2:])
				if isVersionRangeQualifier(qualifier) {
					subject = subject[:versionDetail]
				}
			}
			subject = strings.TrimSpace(subject)
			if subject != "" {
				return strings.TrimSpace(field) + ":" + subject
			}
		}
	}
	issue = strings.TrimSpace(issue)
	if issue == "" {
		return ""
	}
	if !hasField {
		field = "issue"
	}
	if strings.TrimSpace(field) == "" {
		return ""
	}
	return strings.TrimSpace(field) + ":" + issue
}

func isVersionRangeQualifier(qualifier string) bool {
	qualifier = strings.ToLower(strings.TrimSpace(qualifier))
	for _, prefix := range []string{"<", ">", "version ", "versions ", "before ", "prior to ", "up to ", "at least ", "less than "} {
		if strings.HasPrefix(qualifier, prefix) {
			return true
		}
	}
	for _, suffix := range []string{" and earlier", " or earlier", " and later", " or later"} {
		if strings.HasSuffix(qualifier, suffix) {
			return true
		}
	}
	return false
}

func configuredRetryBackoff(d time.Duration) time.Duration {
	if d == 0 {
		return 15 * time.Minute
	}
	if d < 0 {
		return 0
	}
	return d
}

// Repeated rejection or provider failure should not buy a repair/recheck on
// every poll. Keep the existing attempt budget, but give subsequent attempts
// increasing delays. An explicit longer base delay remains authoritative.
func (p *Pipeline) groundingRetryDelay(attempt int) time.Duration {
	delay := p.retryBackoff
	limit := max(delay, 2*time.Hour)
	for n := 1; n < attempt && delay > 0 && delay < limit; n++ {
		if delay >= limit/2 {
			return limit
		}
		delay *= 2
	}
	return delay
}

// processingContract is the hash of everything in a processing key that is the
// same for every item: schemas, prompts and policy versions.
var processingContract = sync.OnceValue(func() hash.Cloner {
	schemas, _ := json.Marshal([]any{briefResponseSchema, revisedBriefSchema, writtenRulesSchema, detectionResponseSchema, groundingReportSchema, claimGroundingReportSchema, llm.MustSchemaOf[materialOmissionEvidenceReport]()})
	prompts := qualitySystemPrompt + qualityPrompt + extractionSystemPrompt + extractionPrompt + briefSystemPrompt + compactAdvisorySystemPrompt + briefPrompt + ruleWriterSystemPrompt + ruleWriterPrompt + groundingSystem + groundingClaimsSystem + groundingRepairSystemPrompt + materialOmissionEvidenceSystem + mergeRelevanceSystemPrompt + mergeRelevancePrompt + roundupContentRelevanceSystemPrompt + roundupContentRelevancePrompt + mergeReviewPolicyVersion
	contract := sha256.New().(hash.Cloner)
	_, _ = io.WriteString(contract, string(schemas)+prompts+processingPolicyVersion+"\x00"+llm.CachePolicyVersion+"\x00")
	return contract
})

func (p *Pipeline) processingKey(item scraper.RawItem) string {
	key, _ := processingContract().Clone()
	_, _ = io.WriteString(key, p.processingPolicy+"\x00"+item.EvidenceRevision())
	return fmt.Sprintf("%x", key.Sum(nil))
}
func (p *Pipeline) processingPolicyKey() string { return p.processingKey(scraper.RawItem{}) }
func (p *Pipeline) processingInputKey(item scraper.RawItem) string {
	// Stable feed revision locates saved work before article enrichment.
	raw := scraper.RawItem{Revision: item.ContentRevision()}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(p.processingKey(raw)+raw.Revision)))
}

// pinnedSourceEvidence returns the evidence saved with this exact source input.
// Fetched articles, vendor advisories and social context are part of the
// candidate built from them. Re-fetching them for unchanged input only adds
// noise: rotating page chrome, changing reply counts or a transient fetch
// failure. Each such difference used to discard the paid candidate, restart
// its grounding budget and, for a held rebuild, buy the same editorial hold
// again on every poll. A new source revision or processing policy refreshes.
func (p *Pipeline) pinnedSourceEvidence(item scraper.RawItem) (scraper.RawItem, bool) {
	if p.db == nil {
		return item, false
	}
	cp, err := p.db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		return item, false
	}
	var state processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		return item, false
	}
	// The comparison ignores delivery clocks: a feed that only bumps its
	// modification time has supplied no new evidence. Discovery claims and
	// quality retries refresh by design; incomplete evidence is retried
	// through the source-refresh backoff.
	if state.PinnedInput == "" || state.PinnedInput != item.EvidenceRevision() || state.QualityRetry ||
		state.Stage != "" || state.ClaimAssessment != nil || state.PolicyKey != p.processingPolicyKey() ||
		state.Item.SourceID != item.SourceID {
		return item, false
	}
	pinned := state.Item
	pinned.Revision, pinned.UpdatedAt = item.ContentRevision(), item.UpdatedAt
	// Serve only evidence identical to what the candidate was built from.
	// YAML decodes nil maps and slices as empty ones, which changes the
	// evidence hash; restore them before comparing. Any other difference
	// falls back to a normal refresh.
	if state.EvidenceKey == "" {
		return item, false
	}
	if p.processingKey(pinned) != state.EvidenceKey {
		nilEmptyCollections(reflect.ValueOf(&pinned).Elem())
		if p.processingKey(pinned) != state.EvidenceKey {
			return item, false
		}
	}
	return pinned, true
}

// nilEmptyCollections resets empty maps and slices to nil throughout v.
func nilEmptyCollections(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			nilEmptyCollections(v.Elem())
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if field := v.Field(i); field.CanSet() {
				nilEmptyCollections(field)
			}
		}
	case reflect.Map, reflect.Slice:
		if v.Len() == 0 && !v.IsNil() && v.CanSet() {
			v.Set(reflect.Zero(v.Type()))
			return
		}
		if v.Kind() == reflect.Slice {
			for i := range v.Len() {
				nilEmptyCollections(v.Index(i))
			}
		}
	}
}

// pinnedInputFor returns the source input evidence this cycle refreshed item
// from completely, or "" when the refresh failed or is unknown. Without a cycle
// memo the candidate keeps the previous refresh-on-resume behavior.
func (p *Pipeline) pinnedInputFor(ctx context.Context, item scraper.RawItem) string {
	memo, _ := ctx.Value(sourceRefreshMemoKey{}).(sourceRefreshMemo)
	result, ok := memo[item.SourceID+"\x00"+item.ContentRevision()]
	if !ok || result.err != nil {
		return ""
	}
	return result.input
}

func (p *Pipeline) saveCandidate(key string, state processingCandidate, retry time.Time) error {
	// YAML retains trusted pipeline-only provenance that model-facing JSON hides.
	state.PolicyKey = p.processingPolicyKey()
	if state.EvidenceKey == "" {
		state.EvidenceKey = p.processingKey(state.Item)
	}
	b, err := yaml.Marshal(state)
	if err != nil {
		return err
	}
	cp := storage.ProcessingCheckpoint{SourceID: state.Item.SourceID, InputKey: key, Payload: string(b), RetryAt: retry}
	if state.owner != nil {
		return state.owner.save(cp)
	}
	return p.db.PutProcessingCheckpoint(cp)
}
func (p *Pipeline) markSeen(item scraper.RawItem) error {
	if err := p.db.MarkSeenRevision(item.SourceID, item.Source, item.Title, item.ContentRevision(), item.EvidenceRevision()); err != nil {
		return err
	}
	p.failures.Succeeded(itemPrefix + item.SourceID)
	return nil
}

// A held provider-output contract failure is not a negative factual verdict.
// The database already stores this typed record in its opaque checkpoint
// payload; no shared storage schema or factual-verdict cache is involved.
type processingGroundingFailure struct {
	Kind           string
	RequestDigest  string
	ContextDigest  string
	EvidenceDigest string
	Detail         string
	Reason         string `yaml:",omitempty"`
	Subcode        string `yaml:",omitempty"`
}

// durableGroundingHoldError marks an item that was safely retained for
// editorial or evidence review. It remains an error for callers that inspect
// processItem directly, but the polling loop must not count it as an
// operational pipeline failure after the hold has been persisted.
type durableGroundingHoldError struct{ err error }

func (e durableGroundingHoldError) Error() string { return e.err.Error() }
func (e durableGroundingHoldError) Unwrap() error { return e.err }

func (p *Pipeline) groundingFailureContextDigest(state processingCandidate) string {
	data, _ := json.Marshal([]any{state.GroundingFailure.RequestDigest, p.processingPolicyKey(), state.EvidenceKey, state.BriefYAML, p.groundingFailureEvidenceDigest(state)})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
func (p *Pipeline) groundingFailureEvidenceDigest(state processingCandidate) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(p.groundingEvidence(state.Item, state.Extraction, state.BriefYAML))))
}

func (p *Pipeline) currentCandidateEvidence(s processingCandidate) bool {
	_, current := p.currentCandidateItem(s)
	return current
}

// currentCandidateItem also returns the durable nil/empty-normalized evidence
// representation, so callers can validate its source-input identity too.
func (p *Pipeline) currentCandidateItem(s processingCandidate) (scraper.RawItem, bool) {
	if s.PolicyKey == "" || s.PolicyKey != p.processingPolicyKey() || s.EvidenceKey == "" || s.Item.SourceID == "" {
		return s.Item, false
	}
	if p.processingKey(s.Item) == s.EvidenceKey {
		return s.Item, true
	}
	item := durableEvidenceItem(s.Item)
	return item, p.processingKey(item) == s.EvidenceKey
}

// durableEvidenceItem restores the nil/empty representation lost in YAML,
// without mutating pointer-bearing source evidence shared with the caller.
func durableEvidenceItem(item scraper.RawItem) scraper.RawItem {
	if item.Discovery != nil {
		discovery := *item.Discovery
		item.Discovery = &discovery
	}
	if item.SigmaRule != nil {
		rule := *item.SigmaRule
		item.SigmaRule = &rule
	}
	nilEmptyCollections(reflect.ValueOf(&item).Elem())
	return item
}

func (p *Pipeline) acceptedGroundingDigest(state processingCandidate) string {
	data, _ := json.Marshal([]any{p.processingPolicyKey(), groundingFindingPolicyVersion,
		state.EvidenceKey, state.Item.SourceID, state.Item.Title, state.BriefYAML,
		p.groundingEvidence(sploitusGroundingItem(state.Item), state.Extraction, state.BriefYAML),
		p.groundingViewWithDoSSeverity(state.BriefYAML, state)})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// A paid request identity binds exactly what the checker receives, while the
// accepted/finding digests above still bind the entire candidate. In particular,
// a fresh cve_verification.checked_at is not new model input.
func (p *Pipeline) groundingInputDigest(state processingCandidate) string {
	return p.groundingDigestWith(state, p.groundingEvidence(sploitusGroundingItem(state.Item), state.Extraction, state.BriefYAML))
}

func (p *Pipeline) groundingDigestWith(state processingCandidate, evidence string) string {
	data, _ := json.Marshal([]any{p.processingPolicyKey(), groundingFindingPolicyVersion,
		state.EvidenceKey, state.Item.SourceID, state.Item.Title, evidence,
		p.groundingViewWithDoSSeverity(state.BriefYAML, state)})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func (p *Pipeline) groundingScopeDigest(state processingCandidate) (string, bool) {
	input := p.groundingInputDigest(state)
	if state.GroundingDeferredInputDigest == "" {
		return input, state.GroundingDeferredScopeDigest == "" && !state.GroundingDeferredLegacy
	}
	if state.GroundingDeferredInputDigest != input {
		return "", false
	}
	return retainedGroundingScopeDigest(state)
}

// retainedGroundingScopeDigest validates only durable request identities. Queue
// scheduling cannot recompute primary facts from a process-local verifier cache:
// a cold cache is not changed evidence. Consumption still compares fresh input
// through groundingScopeDigest before accepting or sending the request.
func retainedGroundingScopeDigest(state processingCandidate) (string, bool) {
	input, scope := state.GroundingDeferredInputDigest, state.GroundingDeferredScopeDigest
	validDigest := func(digest string) bool {
		return len(digest) == sha256.Size*2 && strings.Trim(digest, "0123456789abcdef") == ""
	}
	if !validDigest(input) || !validDigest(scope) {
		return "", false
	}
	if !state.GroundingDeferredLegacy {
		return scope, scope == input
	}
	return scope, true
}

func (p *Pipeline) checkGroundingRequest(ctx context.Context, state *processingCandidate, token, stage, suffix string) (*GroundingResult, error) {
	if state.GroundingDeferredInputDigest == "" && state.GroundingDeferredScopeDigest == "" && !state.GroundingDeferredLegacy {
		state.GroundingDeferredInputDigest = p.groundingInputDigest(*state)
		state.GroundingDeferredScopeDigest = state.GroundingDeferredInputDigest
	}
	scope, ok := p.groundingScopeDigest(*state)
	if !ok {
		return nil, durableGroundingHoldError{err: fmt.Errorf("deferred grounding checker input changed; candidate retained for review")}
	}
	if state.GroundingContractRecovery != nil {
		recovery := state.GroundingContractRecovery
		if recovery.Version != contractRecoveryVersion || recovery.Token != token || recovery.Round != state.GroundingAttemptCount || token == "" {
			return nil, durableGroundingHoldError{err: fmt.Errorf("grounding recovery reservation changed; retaining work")}
		}
		ctx = llm.WithGroundingRecoveryRound(ctx, token)
		state.GroundingDeferredReservation, state.GroundingDeferredStage = token, stage
		if err := p.saveCandidate(p.processingInputKey(state.Item), *state, time.Now().Add(p.contractRecoveryDelay(state.GroundingAttemptCount))); err != nil {
			return nil, err
		}
	}
	callCtx := llm.WithBatchScope(llm.WithCallMetadata(ctx, llm.CallMetadata{Stage: stage}), "grounding:"+token+":"+scope+"/"+suffix)
	checker := p.groundingCheckerFor(state)
	check := checker.Check
	if state.GroundingReview == reviewDue {
		check = checker.Review
	} else if suffix == "recheck" {
		check = checker.Recheck
	}
	result, err := check(callCtx, state.Item.Title,
		p.groundingEvidence(sploitusGroundingItem(state.Item), state.Extraction, state.BriefYAML),
		p.groundingViewWithDoSSeverity(state.BriefYAML, *state))
	if state.GroundingDeferredLegacy && errors.Is(err, llm.ErrRequestNeverSent) {
		// The earlier release noted this check and stopped before it sent it.
		// Nothing was bought, so the round sends its check like any other.
		p.logger.Info("sending a grounding check that an earlier release noted but never sent", "source_id", state.Item.SourceID, "stage", stage)
		state.clearGroundingRequest()
		return p.checkGroundingRequest(ctx, state, token, stage, suffix)
	}
	return result, err
}

// repeatNotedGroundingCheck ends the round of a check whose evidence is no
// longer what it was noted for: an upgrade words it differently, or the CVE
// record was corrected. An answer about other evidence cannot accept the brief,
// and waiting for it would never end. The next visit checks the brief against
// what the sources say now. It counts as a further attempt, so evidence that
// keeps changing ends at the attempt limit.
func (p *Pipeline) repeatNotedGroundingCheck(ctx context.Context, key string, state processingCandidate) error {
	changed := errors.New("deferred grounding checker input changed; candidate retained for review")
	if state.owner != nil {
		return durableGroundingHoldError{err: changed}
	}
	// A source that does not answer right now is not changed evidence.
	if err := p.refreshHeldGroundingEvidence(ctx, state); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return durableGroundingHoldError{err: errors.Join(changed, err)}
	}
	p.logger.Info("checking a brief again: its evidence changed after its last check was noted", "source_id", state.Item.SourceID, "stage", state.GroundingDeferredStage, "attempt", state.GroundingAttemptCount)
	state.clearDeferredGrounding()
	return p.saveCandidate(key, state, time.Now())
}

// groundingCheckerFor returns the checker for a candidate's whole-brief check.
// The brief of an article is long, and the main model overlooks wrong details in
// it unless it thinks longer. A check that an earlier release deferred may only
// consume the answer stored for the request that release sent: it never falls
// back to a new request, and its request stays as it was.
func (p *Pipeline) groundingCheckerFor(state *processingCandidate) *GroundingChecker {
	checker := *p.grounding
	if state.GroundingDeferredLegacy {
		checker.llm, checker.retained = llm.RecoverGroundingSequence(checker.llm), true
	} else {
		checker.thinkLonger = p.deepThinking && isArticle(state.Item)
	}
	return &checker
}

func (p *Pipeline) acceptedGroundingCurrent(state processingCandidate) bool {
	return state.GroundingAcceptedDigest != "" && state.GroundingFindingPolicy == groundingFindingPolicyVersion &&
		state.GroundingFailure == nil && len(state.Issues) == 0 && !state.GroundingRecheckFailed &&
		!state.SploitusPoCRecheckPending && !state.CNAEndpointRecheckPending && p.currentCandidateEvidence(state) &&
		state.GroundingAcceptedDigest == p.acceptedGroundingDigest(state)
}

// A retained finding can suppress only a recheck of the same rejected claim;
// it never supplies a positive grounding verdict.
func (p *Pipeline) groundingFindingsDigest(state processingCandidate) string {
	data, _ := json.Marshal([]any{p.acceptedGroundingDigest(state), state.Issues, state.GroundingFindings})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func (p *Pipeline) retainGroundingFindings(state *processingCandidate, result *GroundingResult) {
	state.GroundingReview = ""
	if result.reviewed {
		state.GroundingReview = reviewDone
	}
	state.GroundingFindings = append([]GroundingFinding(nil), result.Findings...)
	state.GroundingFindingsDigest = ""
	if len(state.GroundingFindings) > 0 {
		state.GroundingFindingsDigest = p.groundingFindingsDigest(*state)
	}
}

func (p *Pipeline) currentGroundingFindings(state processingCandidate) []GroundingFinding {
	if len(state.GroundingFindings) == 0 || state.GroundingFindingsDigest == "" ||
		state.GroundingFindingPolicy != groundingFindingPolicyVersion || !p.currentCandidateEvidence(state) ||
		state.GroundingFindingsDigest != p.groundingFindingsDigest(state) {
		return nil
	}
	return append([]GroundingFinding(nil), state.GroundingFindings...)
}

// A finalization outage is recoverable indefinitely, with a bounded delay.
// Even explicitly disabled ordinary retries cannot repurchase it every poll.
func (p *Pipeline) finalizationRetryDelay(attempt int) time.Duration {
	delay := max(p.retryBackoff, time.Minute)
	const limit = 2 * time.Hour
	delay = min(delay, limit)
	for n := 1; n < attempt && delay < limit; n++ {
		delay = min(delay, limit/2) * 2
	}
	return delay
}

type finalizationReservationKey struct{}
type finalizationReservationError struct{ err error }

func (e finalizationReservationError) Error() string { return e.err.Error() }
func (e finalizationReservationError) Unwrap() error { return e.err }

var errFinalizationNotDue = errors.New("grounded candidate finalization retry is not due")

// Reserve the continuation before any of its paid calls. The checkpoint's
// deadline is authoritative across delivery, restart and direct resumption.
func (p *Pipeline) reserveFinalization(ctx context.Context, key string, state *processingCandidate) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := p.checkPaidAdmission(); err != nil {
		return false, err
	}
	saved, err := p.candidateCheckpointRead(*state)
	if err != nil {
		return false, err
	}
	if saved != nil {
		var previous processingCandidate
		if err := yaml.Unmarshal([]byte(saved.Payload), &previous); err != nil {
			return false, err
		}
		if previous.GroundingAcceptedDigest != "" && previous.GroundingAcceptedDigest == state.GroundingAcceptedDigest {
			if previous.FinalizationAttempts > 0 && time.Now().Before(saved.RetryAt) {
				return false, nil
			}
			state.FinalizationAttempts = max(state.FinalizationAttempts, previous.FinalizationAttempts)
		}
	}
	// Clamp corrupt/legacy counts and avoid integer overflow without exhausting
	// the retry path or reducing an already capped delay.
	state.FinalizationAttempts = min(max(state.FinalizationAttempts, 0), 16) + 1
	if err := p.saveCandidate(key, *state, time.Now().Add(p.finalizationRetryDelay(state.FinalizationAttempts))); err != nil {
		return false, fmt.Errorf("reserving grounded candidate finalization: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := p.checkPaidAdmission(); err != nil {
		return false, err
	}
	return true, nil
}

func (p *Pipeline) groundingFailureHeld(state processingCandidate) bool {
	return state.GroundingFailure != nil && state.GroundingFailure.ContextDigest == p.groundingFailureContextDigest(state)
}
func (p *Pipeline) holdGroundingContractFailure(key string, state *processingCandidate, err error) error {
	var failure *omissionEvidenceContractError
	if !errors.As(err, &failure) {
		return err
	}
	if state.EvidenceKey == "" {
		state.EvidenceKey = p.processingKey(state.Item)
	}
	state.GroundingFailure = &processingGroundingFailure{Kind: failure.FailureKind(), RequestDigest: failure.RequestDigest(), Detail: failure.Error(), Reason: failure.ReasonCode(), Subcode: failure.EvidenceDetailCode()}
	state.GroundingFailure.EvidenceDigest = p.groundingFailureEvidenceDigest(*state)
	state.GroundingFailure.ContextDigest = p.groundingFailureContextDigest(*state)
	state.GroundingContractRecovery = &groundingContractRecovery{Version: contractRecoveryVersion, ContextDigest: state.GroundingFailure.ContextDigest, Failure: state.GroundingFailure}
	if saveErr := p.saveCandidate(key, *state, time.Now().Add(p.contractRecoveryDelay(state.GroundingAttemptCount))); saveErr != nil {
		return fmt.Errorf("saving grounding contract hold: %w", errors.Join(err, saveErr))
	}
	if failure.ReasonCode() == "invalid_corrected_evidence" {
		p.logger.Warn("holding candidate after grounding evidence contract failure", "source_id", state.Item.SourceID, "failure_kind", state.GroundingFailure.Kind, "failure_reason", failure.ReasonCode(), "failure_detail", failure.EvidenceDetailCode(), "request_digest", state.GroundingFailure.RequestDigest, "context_digest", state.GroundingFailure.ContextDigest)
	} else {
		p.logger.Warn("holding candidate after grounding evidence contract failure", "source_id", state.Item.SourceID, "failure_kind", state.GroundingFailure.Kind, "failure_reason", failure.ReasonCode(), "request_digest", state.GroundingFailure.RequestDigest, "context_digest", state.GroundingFailure.ContextDigest)
	}
	return durableGroundingHoldError{err: err}
}

// The verifier cache is process-local. Rehydrate it before deciding whether
// primary evidence changed; a cache miss or transport outage is not a new
// factual input and must not spend another full model check.
func (p *Pipeline) refreshHeldGroundingEvidence(ctx context.Context, state processingCandidate) error {
	if state.owner != nil {
		return ctx.Err()
	}
	if p.cveVerifier == nil {
		return nil
	}
	for id := range groundingTargetCVEs(parseBriefFrontmatter(state.BriefYAML)) {
		_, err := p.cveVerifier.checkCVE(ctx, id)
		if err != nil {
			return fmt.Errorf("primary evidence refresh unavailable; retaining grounding contract hold: %w", err)
		}
		meta := p.cveVerifier.GetMeta(id)
		if meta == nil || meta.CNAUnavailable || meta.Verification.Status == "unavailable" {
			return fmt.Errorf("primary evidence refresh unavailable for %s; retaining grounding contract hold", id)
		}
	}
	return ctx.Err()
}
