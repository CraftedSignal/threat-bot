package pipeline

import (
	"context"
	"errors"
	"fmt"
	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
	"strings"
	"time"
)

func (p *Pipeline) processCandidate(ctx context.Context, key string, state processingCandidate) (resultErr error) {
	if err := p.checkPaidAdmission(); err != nil {
		return err
	}
	if state.GroundingAcceptedDigest != "" {
		// Rehydrate authoritative facts before comparing a persisted accepted
		// check. A restart/cache miss or source outage is not changed evidence.
		if err := p.refreshHeldGroundingEvidence(ctx, state); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if saveErr := p.saveCandidate(key, state, time.Now().Add(p.retryBackoff)); saveErr != nil {
				return saveErr
			}
			return durableGroundingHoldError{err: err}
		}
		if p.acceptedGroundingCurrent(state) {
			p.logger.Info("resuming grounded candidate finalization", "source_id", state.Item.SourceID)
			if err := p.checkPaidAdmission(); err != nil {
				return err
			}
			if err := p.candidateClearGrounding(state); err != nil {
				return fmt.Errorf("clearing accepted grounding attempts: %w", err)
			}
			return p.finishGroundedCandidate(ctx, key, state, state.GroundingValidationNotes)
		}
		state.GroundingAcceptedDigest, state.GroundingValidationNotes = "", nil
		state.FinalizationAttempts = 0
	}
	if state.GroundingFailure != nil && (state.GroundingFailure.Kind == sploitusPoCRecheckBudgetHold || state.GroundingFailure.Kind == cnaEndpointRecheckBudgetHold) {
		return durableGroundingHoldError{err: fmt.Errorf("%s", state.GroundingFailure.Detail)}
	}
	if p.groundingFailureHeld(state) {
		return nil
	}
	// Fresh candidates acquire the same identities saveCandidate persists. Never
	// replace a nonempty identity from an older checkpoint just to create a
	// severity witness.
	if state.PolicyKey == "" {
		state.PolicyKey = p.processingPolicyKey()
	}
	if state.EvidenceKey == "" {
		state.EvidenceKey = p.processingKey(state.Item)
	}
	priorDoS := state
	if state.GroundingFailure != nil && state.GroundingContractRecovery == nil {
		if err := p.candidateClearGrounding(state); err != nil {
			return err
		}
	}
	state.GroundingFailure = nil
	if state.GroundingFindingPolicy != groundingFindingPolicyVersion {
		// Findings produced under an older evidence contract cannot safely
		// instruct a repair. Recheck the saved candidate and preserve its
		// existing durable attempt budget instead of buying a new assembly.
		state.Issues = nil
		state.GroundingFindings, state.GroundingFindingsDigest = nil, ""
		state.GroundingIssueHistory = nil
		state.GroundingRepairedIssues = nil
		state.Accepted = nil
	}
	state.GroundingFindingPolicy = groundingFindingPolicyVersion
	if state.GroundingReview == reviewDue && !p.groundingCheckerFor(&state).hasReview() {
		return p.candidateUngrounded(state, state.BriefYAML, &UngroundedBriefError{Attempts: max(1, state.GroundingAttemptCount), Issues: []string{"the correction left a disputed claim, and no second opinion is configured"}})
	}
	resumeGroundingRound := state.GroundingDeferredReservation != ""
	resumeGroundingRecheck := resumeGroundingRound && state.GroundingDeferredStage == "grounding_recheck"
	// Retain the old raw YAML before verification refreshes checked_at. Primary
	// evidence is rehydrated below; exact normal request/cache binding decides
	// whether this old scope has recoverable work, never a new submission.
	legacyGrounding := state
	legacyGroundingScope := resumeGroundingRound && state.GroundingDeferredInputDigest == "" && state.GroundingDeferredScopeDigest == "" && !state.GroundingDeferredLegacy
	if state.GroundingDeferredStage != "" && state.GroundingDeferredStage != "grounding" && state.GroundingDeferredStage != "grounding_recheck" {
		return durableGroundingHoldError{err: fmt.Errorf("unrecognized deferred grounding stage; candidate retained for review")}
	}
	if resumeGroundingRound {
		token, err := p.candidateGroundingToken(state, state.GroundingAttemptCount)
		if err != nil {
			return err
		}
		if token == "" || token != state.GroundingDeferredReservation || state.GroundingAttemptCount < 1 || state.GroundingAttemptCount > p.maxGroundingAttempts {
			return durableGroundingHoldError{err: fmt.Errorf("deferred grounding reservation changed; candidate retained for review")}
		}
	} else {
		state.clearGroundingRequest()
	}
	if hasStaleCNAFinding(state) || state.CNAEndpointRecheckPending {
		if err := p.refreshHeldGroundingEvidence(ctx, state); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if saveErr := p.saveCandidate(key, state, time.Now().Add(p.retryBackoff)); saveErr != nil {
				return fmt.Errorf("saving CNA evidence retry: %w", saveErr)
			}
			return durableGroundingHoldError{err: fmt.Errorf("refreshing CNA evidence for retained finding: %w", err)}
		}
		primary := p.groundingPrimaryFacts(state.Item, state.Extraction, state.BriefYAML)
		if !matchesRetainedCNAEvidence(state.Item.SourceID, primary) {
			if err := p.saveCandidate(key, state, time.Now().Add(p.retryBackoff)); err != nil {
				return fmt.Errorf("saving changed CNA evidence hold: %w", err)
			}
			return durableGroundingHoldError{err: fmt.Errorf("retained CNA evidence changed; grounding recheck deferred")}
		}
		if removeStaleCNAFinding(&state, primary) {
			state.CNAEndpointRecheckPending = true
			if err := p.saveCandidate(key, state, time.Time{}); err != nil {
				return fmt.Errorf("saving CNA recheck migration: %w", err)
			}
		}
	}
	staleSploitusPoC := state.SploitusPoCRecheckPending
	if removeStaleSploitusPoCOmission(&state) {
		state.SploitusPoCRecheckPending = true
		staleSploitusPoC = true
	}
	staleCNA := state.CNAEndpointRecheckPending
	staleRecheck := staleSploitusPoC || staleCNA
	holdStaleRecheck := func() error {
		if staleCNA {
			return p.holdCNAEndpointRecheckBudget(key, &state)
		}
		return p.holdSploitusPoCRecheckBudget(key, &state)
	}
	if staleRecheck {
		p.logger.Info("rechecking a finding after scoped evidence correction", "source_id", state.Item.SourceID)
		if !resumeGroundingRound && len(state.Issues) == 0 && state.GroundingAttemptCount >= p.maxGroundingAttempts {
			return holdStaleRecheck()
		}
	}
	// secondRound marks a retained candidate that gets one more repair for a
	// finding its re-check raised for the first time.
	secondRound := false
	if state.GroundingRecheckFailed && len(state.Issues) > 0 {
		// A retained finding that a repair was already asked to fix has
		// survived that repair: quarantine it without more paid work. One the
		// re-check raised for the first time has never been repaired and gets
		// its one repair below, within the attempt budget.
		repairedBefore := state.GroundingRepairedIssues
		secondRound = len(repairedBefore) > 0 && !staleRecheck && !rejectGenericCVEBrief(state.Item, state.BriefYAML)
		if !secondRound {
			// Three candidates keep the earlier outcome instead, in which the
			// history the failed re-check wrote holds the retained finding.
			// One has no record of repaired findings: an earlier version
			// wrote its checkpoint, or none of the findings its repairs were
			// asked to fix has an identity. One waits for a fresh check after
			// an evidence correction, where a failed call ends in a durable
			// hold. One is a CVE brief whose repair removed its only affected
			// product: preparing it again would restore the rejected product
			// or drop the candidate without a quarantine row.
			repairedBefore = state.GroundingIssueHistory
		}
		_, repeated := trackGroundingIssueCycle(repairedBefore, state.Issues)
		if repeated {
			attempts := max(1, state.GroundingAttemptCount)
			p.logger.Warn("quarantining repeated grounding finding", "source_id", state.Item.SourceID, "attempt", attempts, "issues", state.Issues)
			return p.candidateUngrounded(state, state.BriefYAML, &UngroundedBriefError{Attempts: attempts, Issues: state.Issues})
		}
		state.GroundingRecheckFailed = false
	}
	item, extraction := state.Item, state.Extraction
	briefYAML := state.BriefYAML
	var err error
	if !state.RulesChecked && state.RuleRepairReservation == "" {
		state.RuleRepairReservation = uuid.NewString()
	}
	if err := p.saveCandidate(key, state, time.Time{}); err != nil {
		return err
	}
	// The assembler can drop an affected vendor/product that the extraction,
	// the NVD CPEs or the CNA still name; restore it so the generic-CVE
	// rejection below only fires when every source is empty.
	if backfilled, stages := backfillAffectedFromSources(item, extraction, briefYAML); len(stages) > 0 {
		briefYAML = backfilled
		p.logger.Info("backfilled affected vendor/product into assembled brief", "source_id", item.SourceID, "stages", stages)
	}
	// The rules are written once the brief is, by a model of their own. Then the
	// Sigma parser's errors and the tests a rule fails go back to that model; a
	// rule that stays wrong is dropped.
	var repairNotes []string
	if !state.RulesChecked {
		var ruleErr error
		ruleCtx := llm.WithBatchScope(ctx, "rule:"+state.RuleRepairReservation)
		briefYAML, ruleErr = p.writeRules(ruleCtx, key, &state, briefYAML)
		if ruleErr == nil {
			briefYAML, repairNotes, ruleErr = p.rulesWriter.RepairRules(llm.WithCallMetadata(ruleCtx, llm.CallMetadata{Stage: "rule_repair"}), briefYAML)
		}
		if ruleErr != nil {
			var pending *llm.PendingBatchError
			if errors.As(ruleErr, &pending) {
				return errors.Join(ruleErr, p.saveCandidate(key, state, pendingRetryAt(ruleErr)))
			}
			return ruleErr
		}
		state.Writing, state.RuleRepairReservation, state.RulesChecked = nil, "", true
	}

	if p.paidAdmissionClosed() {
		state.BriefYAML = briefYAML
		if err := p.saveCandidate(key, state, time.Time{}); err != nil {
			return err
		}
		return paidadmission.ErrDeferred
	}
	// Inject the originating scraper name so the publisher's classifier
	// can distinguish rule-feed sources (Sigma HQ / Splunk ESCU /
	// Elastic) from vulnerability writeups that the assembler attached
	// a synthesized Sigma rule to. Without this, every brief would
	// look the same to classifyType.
	briefYAML = injectSourceField(briefYAML, item.Source)
	// The source item is the provenance for this brief. The assembler can
	// return an empty references list even when the item has a public URL;
	// that would make the public site reject the entire deployment batch.
	briefYAML, err = ensureInitialSourceReference(briefYAML, item.URL)
	if err != nil {
		return p.candidateInvalid(state, &InvalidBriefYAMLError{Err: err, Raw: briefYAML})
	}
	briefYAML = normalizeDetectionSeverity(briefYAML, item)

	// Briefs sourced directly from exploit trackers are, by definition,
	// about a public exploit or PoC — set has_poc and record the source URL.
	if isExploitTracker(item.Source) {
		briefYAML = injectBoolField(briefYAML, "has_poc", true)
		if item.URL != "" {
			briefYAML = injectStringListField(briefYAML, "poc_references", item.URL)
		}
	}

	// Also set has_poc when the source says an exploit or PoC is public
	// ("The exploit has been released to the public and may be used"). The
	// source decides, not the model's content: has_poc is pipeline-owned and
	// hidden from grounding, so a PoC claim the model invented must not set it.
	if sourceReportsPublicExploit(item) {
		briefYAML = injectBoolField(briefYAML, "has_poc", true)
	}

	// Validate and clean the brief.
	cleanedYAML, validationNotes, dosCapped, valErr := p.validator.validateWithDoSCap(briefYAML)
	if valErr != nil {
		return p.candidateInvalid(state, &InvalidBriefYAMLError{Err: valErr, Raw: briefYAML})
	}
	validationNotes = append(repairNotes, validationNotes...)
	if len(validationNotes) > 0 {
		p.logger.Info("brief validation notes", "source_id", item.SourceID, "notes", validationNotes)
	}

	// Fact-checking verification: IOC format, CVE existence, grounding.
	iocYAML, iocNotes := p.iocVerifier.Verify(cleanedYAML)
	if len(iocNotes) > 0 {
		cleanedYAML = iocYAML
		validationNotes = append(validationNotes, iocNotes...)
		p.logger.Info("IOC format verification notes", "source_id", item.SourceID, "notes", iocNotes)
	}

	cveYAML, cveNotes := p.cveVerifier.Verify(ctx, cleanedYAML)
	cleanedYAML = cveYAML
	if len(cveNotes) > 0 {
		validationNotes = append(validationNotes, cveNotes...)
		p.logger.Info("CVE verification notes", "source_id", item.SourceID, "notes", cveNotes)
	}

	// Reject CVE briefs the LLM couldn't pin to a vendor or product.
	// They render as "Unauthenticated remote access via unsecured
	// configuration interface (CVE-…)" — accurate but useless because
	// nobody knows what to patch or scope detections to.
	if rejectGenericCVEBrief(item, cleanedYAML) {
		p.logger.Warn("rejecting generic CVE brief — no affected vendor/product extracted",
			"source_id", item.SourceID, "title", item.Title)
		if err := p.candidateSeen(state); err != nil {
			return fmt.Errorf("recording seen item: %w", err)
		}
		return nil
	}

	// Facts the source states are rendered by code, never left to the LLM:
	// affected version ranges and the advisory severity. This runs before the
	// first grounding check so the checker sees the final values.
	cleanedYAML = p.injectSourceRanges(cleanedYAML, item, extraction)
	cleanedYAML = p.injectReleaseList(cleanedYAML, &state)
	cleanedYAML = p.normalizeSeverity(cleanedYAML, item, extraction)

	state.BriefYAML = cleanedYAML
	p.recordDoSSeverityWitness(&state, dosCapped, &priorDoS, false)
	cleanedYAML = state.BriefYAML
	if resumeGroundingRound {
		if legacyGroundingScope {
			state.GroundingDeferredInputDigest = p.groundingInputDigest(legacyGrounding)
			state.GroundingDeferredScopeDigest = p.acceptedGroundingDigest(legacyGrounding)
			state.GroundingDeferredLegacy = true
		}
		if _, ok := p.groundingScopeDigest(state); !ok {
			// The check was noted for the saved brief. A correction is prepared
			// differently from a brief that is visited again, and so is a brief
			// of another release. The answer belongs to the brief it was asked
			// about: use that one.
			state.BriefYAML, _ = p.cveVerifier.Verify(ctx, priorDoS.BriefYAML)
			p.recordDoSSeverityWitness(&state, false, &priorDoS, false)
			cleanedYAML = state.BriefYAML
		}
		if _, ok := p.groundingScopeDigest(state); !ok {
			return p.repeatNotedGroundingCheck(ctx, key, state)
		}
	}
	if err := p.saveCandidate(key, state, time.Now().Add(p.retryBackoff)); err != nil {
		return err
	}
	if err := p.checkPaidAdmission(); err != nil {
		return err
	}
	var attempts int
	if resumeGroundingRound {
		attempts = state.GroundingAttemptCount
	} else if state.GroundingContractRecovery != nil {
		var reserved bool
		attempts, reserved, err = p.candidateReserveGrounding(state, p.maxGroundingAttempts)
		if err == nil && !reserved {
			state.GroundingAttemptCount = attempts
			if err := p.saveCandidate(key, state, time.Now().Add(p.contractRecoveryDelay(attempts))); err != nil {
				return err
			}
			return p.completeCandidateSourceReview(key, state, storage.SourceReviewGrounding, storage.SourceReviewOpen)
		}
	} else if staleRecheck && len(state.Issues) == 0 {
		var reserved bool
		attempts, reserved, err = p.candidateReserveGrounding(state, p.maxGroundingAttempts)
		if err == nil && !reserved {
			state.GroundingAttemptCount = attempts
			return holdStaleRecheck()
		}
	} else {
		attempts, _, err = p.candidateReserveGrounding(state, 0)
	}
	if err != nil {
		return fmt.Errorf("reserving grounding attempt: %w", err)
	}
	if attempts > p.maxGroundingAttempts {
		if p.acceptedStands(ctx, &state, nil) {
			return p.keepAcceptedBrief(ctx, key, &state, validationNotes, "its attempts are used up")
		}
		if staleRecheck && len(state.Issues) == 0 {
			state.GroundingAttemptCount = attempts
			return holdStaleRecheck()
		}
		return p.candidateUngrounded(state, cleanedYAML, &UngroundedBriefError{Attempts: p.maxGroundingAttempts, Issues: []string{"grounding retry budget exhausted"}})
	}
	retryDelay := p.groundingRetryDelay(attempts)
	if state.GroundingContractRecovery != nil {
		retryDelay = p.contractRecoveryDelay(attempts)
	}
	state.GroundingAttemptCount = attempts
	reservationToken := ""
	groundingRoundComplete := false
	groundingDispatchStage := ""
	if p.admission != nil || resumeGroundingRound || llm.StructuredBatchActive(ctx) || state.GroundingContractRecovery != nil {
		reservationToken, err = p.candidateGroundingToken(state, attempts)
		if err != nil {
			return err
		}
		if reservationToken == "" {
			return durableGroundingHoldError{err: fmt.Errorf("grounding reservation changed before dispatch; candidate retained for review")}
		}
		if state.GroundingContractRecovery != nil {
			recovery := state.GroundingContractRecovery
			if recovery.Version != contractRecoveryVersion || resumeGroundingRound && (recovery.Round != attempts || recovery.Token != reservationToken) {
				return durableGroundingHoldError{err: fmt.Errorf("grounding recovery round changed; retaining work")}
			}
			recovery.Round, recovery.Token = attempts, reservationToken
		}
		// A resumed cached artifact can be consumed before its verdict is saved.
		// Keep the durable token/stage through every pre-call checkpoint write.
		defer func() {
			var pending *llm.PendingBatchError
			if (!errors.Is(resultErr, paidadmission.ErrDeferred) && !errors.As(resultErr, &pending)) || state.GroundingAcceptedDigest != "" || groundingRoundComplete {
				return
			}
			state.GroundingDeferredReservation = reservationToken
			state.GroundingDeferredStage = groundingDispatchStage
			resultErr = errors.Join(resultErr, p.saveCandidate(key, state, time.Time{}))
		}()
	}
	if attempts > 1 || reservationToken != "" {
		// Persist the longer delay before making a provider call so an outage
		// or process restart cannot fall back to the first-attempt schedule.
		if err := p.saveCandidate(key, state, time.Now().Add(retryDelay)); err != nil {
			return err
		}
	}
	// Only failed model calls count as unavailable grounding. Storage or
	// publication errors must preserve the candidate for retry.
	groundingUnavailable := false
	groundingConsumed := false
	consumeDeferredGrounding := func() {
		if state.GroundingDeferredReservation != "" {
			groundingConsumed = true
			state.clearDeferredGrounding()
		}
	}
	defer func() {
		// A definite failure consumes the reserved round. Persist that transition
		// before unavailable accounting/quarantine so online failures cannot keep
		// reusing one round forever. A failed write retains the old exact identity.
		if groundingConsumed && state.GroundingFailure == nil && state.GroundingAcceptedDigest == "" {
			if saveErr := p.saveCandidate(key, state, time.Now().Add(retryDelay)); saveErr != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("saving consumed grounding reservation: %w", saveErr))
				return
			}
		}
		if !groundingUnavailable || resultErr == nil || ctx.Err() != nil || state.GroundingFailure != nil {
			return
		}
		_ = p.candidateEvent(state, key, "grounding", "unavailable")
		if attempts >= p.maxGroundingAttempts {
			if state.GroundingContractRecovery != nil {
				resultErr = p.completeCandidateSourceReview(key, state, storage.SourceReviewGrounding, storage.SourceReviewOpen)
				return
			}
			if staleRecheck {
				resultErr = holdStaleRecheck()
				return
			}
			resultErr = p.candidateUngrounded(state, cleanedYAML, &UngroundedBriefError{Attempts: attempts, Issues: []string{"grounding unavailable within retry budget: " + resultErr.Error()}})
		}
	}()

	var groundingResult *GroundingResult
	var groundingErr error
	needsRecheck := resumeGroundingRecheck
	hadPriorIssues := len(state.Issues) > 0
	// A saved pending recheck bypasses the initial check and repair. Its
	// report is consumed below under the original rejection/budget handling.
	if !resumeGroundingRecheck && hadPriorIssues {
		groundingResult = &GroundingResult{Issues: state.Issues, Findings: p.currentGroundingFindings(state), reviewed: state.GroundingReview == reviewDone}
	} else if !resumeGroundingRecheck {
		groundingDispatchStage = "grounding"
		groundingResult, groundingErr = p.checkGroundingRequest(ctx, &state, reservationToken, groundingDispatchStage, "initial")
		if groundingErr == nil && groundingResult != nil {
			logInitialGroundingAssessment(p.logger, item, state.AttemptID, groundingResult)
		}
	}
	var pending *llm.PendingBatchError
	if errors.Is(groundingErr, paidadmission.ErrDeferred) || errors.As(groundingErr, &pending) {
		return groundingErr
	}
	// A corrected brief whose recheck got no answer is checked here.
	requestedCorrection := !resumeGroundingRecheck && !hadPriorIssues && state.Accepted != nil
	if groundingErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(groundingErr, ctxErr) {
			return ctxErr
		}
		if requestedCorrection && p.uncheckable(groundingErr, attempts) && p.acceptedStands(ctx, &state, nil) {
			return p.keepAcceptedBrief(ctx, key, &state, validationNotes, "the corrected brief could not be checked: "+groundingErr.Error())
		}
		consumeDeferredGrounding()
		groundingUnavailable = true
		return p.holdGroundingContractFailure(key, &state, fmt.Errorf("grounding check: %w", groundingErr))
	}
	noteRemovedMappings := func(stage string, mappings []string) {
		validationNotes = append(validationNotes, "grounding: removed unsupported technique mappings "+strings.Join(mappings, ", "))
		p.logger.Info("removed unsupported technique mappings in code", "source_id", item.SourceID, "attempt", attempts, "stage", stage, "mappings", mappings)
	}
	dropDisputedRules := func() {
		rest, rules := p.settleDisputedRules(&state, groundingResult)
		if len(rules) > 0 {
			cleanedYAML = state.BriefYAML
			validationNotes = append(validationNotes, "grounding: removed disputed rules "+strings.Join(rules, ", "))
			p.logger.Info("removed disputed rules in code", "source_id", item.SourceID, "attempt", attempts, "stage", groundingDispatchStage, "rules", rules, "issues", groundingResult.Issues)
		}
		groundingResult = rest
	}
	if !resumeGroundingRecheck {
		dropDisputedRules()
	}
	// A completed check that only disputes named entries of one supported list
	// can be settled by deleting exactly those entries. Pending work has already
	// returned above; no saved paid checker input is changed before consumption.
	settledInCode := func(result *GroundingResult) bool {
		removed, ok := p.settleUnsupportedTTPs(&state, result)
		operatingSystems := false
		if !ok {
			removed, ok = p.settleUnsupportedList(&state, result, removeUnsupportedOperatingSystems)
			if !ok {
				return false
			}
			operatingSystems = true
		}
		cleanedYAML = state.BriefYAML
		for _, issue := range result.Issues {
			validationNotes = append(validationNotes, fmt.Sprintf("grounding: %s", issue))
		}
		if operatingSystems {
			validationNotes = append(validationNotes, "grounding: removed unsupported operating systems "+strings.Join(removed, ", "))
			p.logger.Info("removed unsupported operating systems in code", "source_id", item.SourceID, "attempt", attempts, "stage", groundingDispatchStage, "operating_systems", removed)
		} else {
			noteRemovedMappings(groundingDispatchStage, removed)
		}
		return true
	}
	if !resumeGroundingRecheck && !groundingResult.Grounded && settledInCode(groundingResult) {
		groundingResult = &GroundingResult{Grounded: true, Unproven: groundingResult.Unproven}
	}
	if requestedCorrection && !groundingResult.Grounded && p.acceptedStands(ctx, &state, groundingResult) {
		return p.keepAcceptedBrief(ctx, key, &state, validationNotes, "the fact check refused the corrected brief: "+strings.Join(groundingResult.Issues, "; "))
	}
	// A held correction was admitted for its finding, with a budget of its own.
	if !resumeGroundingRecheck && state.owner == nil {
		accepted := groundingResult.Grounded
		groundingResult = withCorrectionRequests(groundingResult, cleanedYAML, state.GroundingRepairedIssues)
		if accepted && !groundingResult.Grounded {
			p.rememberAccepted(&state)
		}
	}
	if !resumeGroundingRecheck && !groundingResult.Grounded {
		for _, issue := range groundingResult.Issues {
			validationNotes = append(validationNotes, fmt.Sprintf("grounding: %s", issue))
		}
		state.Issues = groundingResult.Issues
		p.retainGroundingFindings(&state, groundingResult)
		if err := p.checkPaidAdmission(); err != nil {
			return err
		}
		// Record what this repair is asked to fix, so a re-check that raises
		// the same finding again can be told from one that raises a new one.
		state.GroundingRepairedIssues, _ = trackGroundingIssueCycle(state.GroundingRepairedIssues, groundingResult.Issues)
		if err := p.saveCandidate(key, state, time.Now().Add(retryDelay)); err != nil {
			return err
		}
		repairSource := p.groundingEvidence(sploitusGroundingItem(item), extraction, cleanedYAML)
		repairCtx := llm.WithCallMetadata(ctx, llm.CallMetadata{Stage: "grounding_repair"})
		if reservationToken != "" {
			// The correction is the next request of this round. It is noted for
			// the brief as it is now, without the rules that code removed.
			state.clearGroundingRequest()
			state.GroundingDeferredInputDigest = p.groundingInputDigest(state)
			state.GroundingDeferredScopeDigest = state.GroundingDeferredInputDigest
			groundingDispatchStage = "grounding"
			repairCtx = llm.WithBatchScope(repairCtx, "grounding:"+reservationToken+":"+state.GroundingDeferredScopeDigest+"/initial")
		}
		repaired, err := p.grounding.repair(repairCtx, item.Title, repairSource, cleanedYAML, groundingResult.Issues, repairGuidance(item, repairSource))
		if err != nil {
			if errors.Is(err, paidadmission.ErrDeferred) || errors.As(err, &pending) {
				return err
			}
			if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
				return ctxErr
			}
		}
		var invalid *InvalidBriefYAMLError
		unavailable := err != nil && !errors.As(err, &invalid)
		flaggedYAML := cleanedYAML
		repairCapped := false
		if err == nil {
			var restored []string
			if repaired, restored = restoreUndisputedSections(flaggedYAML, repaired, groundingResult); len(restored) > 0 {
				p.logger.Info("restored sections that the correction left out", "source_id", item.SourceID, "attempt", attempts, "sections", restored)
			}
			cleanedYAML, repairCapped, err = p.prepareCorrection(ctx, &state, repaired)
		}
		// A dispute that the correction does not settle ends the round, unless
		// only the first model has raised it: then the second opinion decides.
		// A correction that nobody could make is tried again first.
		undecided := !groundingResult.reviewed && p.groundingCheckerFor(&state).hasReview()
		review := ""
		switch {
		case err == nil:
		case (!unavailable || attempts >= p.maxGroundingAttempts) && p.acceptedStands(ctx, &state, nil):
			return p.keepAcceptedBrief(ctx, key, &state, validationNotes, "the correction failed: "+err.Error())
		case undecided && (!unavailable || attempts >= p.maxGroundingAttempts):
			p.logger.Warn("correction failed; asking for a second opinion", "source_id", item.SourceID, "attempt", attempts, "error", err)
			cleanedYAML, review = flaggedYAML, reviewDue
		case errors.As(err, &invalid):
			return p.candidateInvalid(state, invalid)
		case unavailable:
			consumeDeferredGrounding()
			groundingUnavailable = true
			return fmt.Errorf("grounding repair: %w", err)
		default:
			return err
		}
		// A repair that still states a flagged claim verbatim almost never
		// passes its recheck, so do not pay for one. Restored findings must
		// match the exact checked candidate, evidence and finding policy.
		if kept := keptFlaggedClaims(flaggedYAML, cleanedYAML, item.URL, groundingResult.Findings, nil); review == "" && len(kept) > 0 {
			issues := make([]string, len(kept))
			fields := make([]string, len(kept))
			findings := make([]GroundingFinding, len(kept))
			for i, claim := range kept {
				issues[i], fields[i], findings[i] = claim.Finding.Issue, claim.Field, claim.Finding
			}
			// A repair that fixed the text and kept only flagged technique
			// mappings leaves what code does without a model: those entries
			// are deleted, and the recheck reads the result. Any other kept
			// claim is left to the second opinion or ends the round here.
			trimmed, mappings, removed := removeKeptUnsupportedTTPs(flaggedYAML, cleanedYAML, &GroundingResult{Findings: findings, Issues: issues})
			switch {
			case removed:
				cleanedYAML = trimmed
				noteRemovedMappings("grounding_repair", mappings)
			case undecided:
				review = reviewDue
			default:
				p.logger.Warn("repair kept flagged claim; skipping recheck", "source_id", item.SourceID, "attempt", attempts, "fields", fields, "issues", issues)
				return p.quarantineKeptGroundingClaims(key, &state, cleanedYAML, attempts, issues)
			}
		}
		priorRepairDoS := state
		state.BriefYAML, state.Issues, state.GroundingReview = cleanedYAML, nil, review
		state.GroundingFindings, state.GroundingFindingsDigest = nil, ""
		// An unchanged repair can refer to an earlier cap, but its label is
		// model-authored unless this validation capped it again.
		p.recordDoSSeverityWitness(&state, repairCapped, &priorRepairDoS, err == nil)
		cleanedYAML = state.BriefYAML
		state.GroundingRecheckFailed = false
		if err := p.saveCandidate(key, state, time.Now().Add(retryDelay)); err != nil {
			return err
		}
		needsRecheck = true
	}
	if needsRecheck {
		groundingDispatchStage = "grounding_recheck"
		if !resumeGroundingRecheck {
			// A completed repair is new checker input in the same reserved round.
			state.clearGroundingRequest()
		}
		// Pin before the admission boundary too: a held recheck must resume the
		// repaired input, not reconstruct an old initial-check scope.
		if state.GroundingDeferredInputDigest == "" {
			state.GroundingDeferredInputDigest = p.groundingInputDigest(state)
			state.GroundingDeferredScopeDigest = state.GroundingDeferredInputDigest
		}
		if err := p.checkPaidAdmission(); err != nil {
			return err
		}
		groundingResult, err = p.checkGroundingRequest(ctx, &state, reservationToken, groundingDispatchStage, "recheck")
		if err != nil {
			if errors.Is(err, paidadmission.ErrDeferred) || errors.As(err, &pending) {
				return err
			}
			if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
				return ctxErr
			}
			if p.uncheckable(err, attempts) && p.acceptedStands(ctx, &state, nil) {
				return p.keepAcceptedBrief(ctx, key, &state, validationNotes, "the corrected brief could not be checked: "+err.Error())
			}
			consumeDeferredGrounding()
			groundingUnavailable = true
			return p.holdGroundingContractFailure(key, &state, fmt.Errorf("grounding recheck: %w", err))
		}
		dropDisputedRules()
		if !groundingResult.Grounded && settledInCode(groundingResult) {
			groundingResult = &GroundingResult{Grounded: true}
		}
		if !groundingResult.Grounded && p.acceptedStands(ctx, &state, groundingResult) {
			return p.keepAcceptedBrief(ctx, key, &state, validationNotes, "the fact check refused the corrected brief: "+strings.Join(groundingResult.Issues, "; "))
		}
		if !groundingResult.Grounded {
			state.clearDeferredGrounding()
			groundingRoundComplete = true
			if p.paidAdmissionClosed() {
				state.Issues = groundingResult.Issues
				p.retainGroundingFindings(&state, groundingResult)
				state.GroundingRecheckFailed = true
				state.GroundingDeferredReservation = ""
				return errors.Join(paidadmission.ErrDeferred, p.saveCandidate(key, state, time.Time{}))
			}
			p.decisions.record(outcomeRejectedUngrounded)
			history, repeated := trackGroundingIssueCycle(state.GroundingIssueHistory, groundingResult.Issues)
			if repeated {
				p.logger.Warn("quarantining repeated grounding finding", "source_id", item.SourceID, "attempt", attempts, "issues", groundingResult.Issues)
				return p.candidateUngrounded(state, cleanedYAML, &UngroundedBriefError{Attempts: attempts, Issues: groundingResult.Issues})
			}
			state.GroundingIssueHistory = history
			state.Issues = groundingResult.Issues
			p.retainGroundingFindings(&state, groundingResult)
			state.GroundingRecheckFailed = true
			if err := p.saveCandidate(key, state, time.Now().Add(retryDelay)); err != nil {
				return err
			}
			if err := p.candidateEvent(state, key, "grounding", "rejected"); err != nil {
				return err
			}
			if attempts >= p.maxGroundingAttempts {
				return p.candidateUngrounded(state, cleanedYAML, &UngroundedBriefError{Attempts: attempts, Issues: groundingResult.Issues})
			}
			p.logger.Warn("retaining ungrounded item for retry", "source_id", item.SourceID, "attempt", attempts, "max_attempts", p.maxGroundingAttempts, "issues", groundingResult.Issues)
			return nil
		}
		p.logger.Info("repaired ungrounded brief", "source_id", item.SourceID)
	}
	state.BriefYAML = cleanedYAML
	return p.acceptCandidate(ctx, key, &state, validationNotes)
}

// finishGroundedCandidate repeats only deterministic enrichment and the
// publication/merge step that deferred the already checked candidate.
func (p *Pipeline) finishGroundedCandidate(ctx context.Context, key string, state processingCandidate, validationNotes []string) error {
	// Same-incident selection reserves at its first provider boundary. Pure
	// deterministic draft/checkpoint completion must remain immediately retryable.
	reserved := false
	ctx = context.WithValue(ctx, finalizationReservationKey{}, func() error {
		if reserved {
			return nil
		}
		proceed, err := p.reserveFinalization(ctx, key, &state)
		if err != nil {
			return finalizationReservationError{err: err}
		}
		if !proceed {
			return errFinalizationNotDue
		}
		reserved = true
		return nil
	})
	item, extraction, preCVEs := state.Item, state.Extraction, state.PreCVEs
	score, confidence, cleanedYAML := state.Score, state.Confidence, state.BriefYAML
	var err error

	// CVE enrichment: add EPSS, CVSS, KEV data per CVE.
	subjects := candidateSubjectCVEs(item, extraction)
	cleanedYAML, cves := p.cveEnricher.EnrichSubjects(cleanedYAML, subjects)

	// Watchlist matching.
	watchlistMatch := false
	wl := p.getWatchlist()
	if wl != nil {
		var parsed map[string]interface{}
		_ = yaml.Unmarshal([]byte(cleanedYAML), &parsed)
		wb := WatchlistBrief{
			Title:       fmt.Sprintf("%v", parsed["title"]),
			Summary:     fmt.Sprintf("%v", parsed["summary"]),
			ThreatActor: fmt.Sprintf("%v", parsed["threat_actor"]),
		}
		if content, ok := parsed["content"].(string); ok {
			wb.Content = content
		}
		if tags, ok := parsed["tags"].([]interface{}); ok {
			for _, t := range tags {
				wb.Tags = append(wb.Tags, fmt.Sprintf("%v", t))
			}
		}
		watchlistMatch = wl.Matches(wb)
	}

	// Priority classification.
	corroborated := false
	for _, cveID := range corroborationCVEs(cleanedYAML, subjects) {
		count, _ := p.db.CountDistinctSourcesForCVE(cveID)
		if count >= 2 {
			corroborated = true
			break
		}
	}

	// Active exploitation is a structured, attributed evidence state. The CVE
	// enricher creates that state for KEV records; prose and bare booleans do
	// not independently establish exploitation.
	activeExploitation := confirmedExploitationEvidence(cleanedYAML)

	if normalizedYAML, severityNotes := NormalizeOperationalSeverity(cleanedYAML, SeverityContext{
		CVEs:               cves,
		ActiveExploitation: activeExploitation,
		WatchlistMatch:     watchlistMatch,
	}); len(severityNotes) > 0 {
		cleanedYAML = normalizedYAML
		validationNotes = append(validationNotes, severityNotes...)
		p.logger.Info("severity normalization notes", "source_id", item.SourceID, "notes", severityNotes)
	}

	hasRules := strings.Contains(cleanedYAML, "rules:")
	hasIOCs := strings.Contains(cleanedYAML, "iocs:")

	priorityResult := ComputePriority(PriorityInput{
		CVEs:               cves,
		ActiveExploitation: activeExploitation,
		SourceConfidence:   confidence,
		Corroborated:       corroborated,
		WatchlistMatch:     watchlistMatch,
		HasRules:           hasRules,
		HasIOCs:            hasIOCs,
	})

	cleanedYAML = EnrichBriefWithPriority(cleanedYAML, priorityResult)
	cleanedYAML = EnrichBriefWithSourceAssessment(cleanedYAML, SourceAssessmentInput{
		Source:             item.Source,
		SourceConfidence:   confidence,
		Corroborated:       corroborated,
		ActiveExploitation: activeExploitation,
	})
	p.logger.Info("priority classified", "source_id", item.SourceID, "tier", priorityResult.Tier, "score", priorityResult.Score, "signals", priorityResult.Signals)

	// Rumour classification: low-confidence forum/social source with no CVE
	// reference, no corroboration, and no exploitation evidence is unconfirmed
	// chatter. Override severity → "rumour" so consumers can dismiss it cheaply.
	if item.Discovery != nil && extraction != nil {
		cleanedYAML = EnrichBriefWithRumourAssessment(cleanedYAML, extraction.ClaimAssessment)
		p.logger.Info("classified as evidence-backed likely rumour", "source_id", item.SourceID)
	} else if IsRumour(RumourInput{
		SourceConfidence:   confidence,
		CVEs:               cves,
		Corroborated:       corroborated,
		ActiveExploitation: activeExploitation,
		WatchlistMatch:     watchlistMatch,
		HasSigmaRule:       item.SigmaRule != nil,
	}) {
		// A plain rumour (low-confidence source, no CVE, no corroboration)
		// carries no claim assessment, so it can never satisfy the
		// likely-rumour contract. Hold it like a social rumour below the
		// likely gate instead of building a brief that is always quarantined.
		p.logger.Info("holding rumour: low-confidence source with no CVE, corroboration or claim assessment cannot meet the likely-rumour contract; no brief created",
			"source_id", item.SourceID, "confidence", confidence)
		if err := p.candidateSeen(state); err != nil {
			return fmt.Errorf("recording seen item: %w", err)
		}
		return nil
	}

	// Enrichment changes severity, priority, evidence, and assessment fields.
	// Re-run the semantic release gate over the exact document that can be
	// saved or auto-published.
	finalYAML, finalNotes, finalErr := p.validator.Validate(cleanedYAML)
	if finalErr != nil {
		return p.candidateInvalid(state, &InvalidBriefYAMLError{Err: finalErr, Raw: cleanedYAML})
	}
	cleanedYAML = finalYAML
	validationNotes = append(validationNotes, finalNotes...)
	if err := ValidateBriefContract(cleanedYAML); err != nil {
		return p.candidateInvalid(state, &InvalidBriefYAMLError{Err: err, Raw: cleanedYAML})
	}

	if state.owner != nil {
		return p.finishCorrectionCandidate(ctx, state, cleanedYAML, validationNotes)
	}

	// Reject briefs without detection evidence or a supported operational action.
	if !isActionableBrief(cleanedYAML) {
		if state.RebuildDraftID != "" {
			return p.holdDraftRebuild(key, state, cleanedYAML, "rebuilt candidate has no supported operational action")
		}
		p.logger.Info("skipping non-actionable brief", "source_id", item.SourceID, "title", item.Title)
		if err := p.candidateSeen(state); err != nil {
			return fmt.Errorf("recording seen item: %w", err)
		}
		return nil
	}
	if state.RebuildDraftID != "" {
		if repairedYAML, ok := p.repairMissingHuntLeadGrounded(ctx, item, cleanedYAML); ok {
			cleanedYAML = repairedYAML
		}
		return p.finishDraftRebuild(ctx, key, state, cleanedYAML)
	}
	if handled, err := p.mergeSameWeekAssembledProductBrief(cleanedYAML, item, preCVEs, extraction); err != nil {
		p.logger.Warn("same-week product merge failed; deferring item to prevent a duplicate", "source_id", item.SourceID, "error", err)
		return nil
	} else if handled {
		p.decisions.record(outcomeMerged)
		p.logger.Info("merged assembled same-week product brief", "source_id", item.SourceID, "title", item.Title)
		if err := p.candidateSeen(state); err != nil {
			return fmt.Errorf("recording seen item: %w", err)
		}
		return nil
	}
	if handled, err := p.mergeSameIncidentAssembledProductBrief(ctx, cleanedYAML, item, preCVEs, extraction); err != nil {
		if errors.Is(err, errFinalizationNotDue) {
			return nil
		}
		var reservationErr finalizationReservationError
		if errors.As(err, &reservationErr) || errors.Is(err, paidadmission.ErrDeferred) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		p.logger.Warn("same-incident product merge unavailable; deferring item to prevent a duplicate", "source_id", item.SourceID, "error", err)
		return nil
	} else if handled {
		p.decisions.record(outcomeMerged)
		if err := p.candidateSeen(state); err != nil {
			return fmt.Errorf("recording seen item: %w", err)
		}
		return nil
	}
	cleanedYAML, err = p.ensureUniqueDraftIdentity(cleanedYAML, item)
	if err != nil {
		return fmt.Errorf("reserving public brief identity: %w", err)
	}
	if repairedYAML, ok := p.repairMissingHuntLeadGrounded(ctx, item, cleanedYAML); ok {
		cleanedYAML = repairedYAML
		validationNotes = append(validationNotes, huntLeadGeneratedNote)
	}
	reviewIssues := p.editorialIssues(cleanedYAML)
	for _, issue := range reviewIssues {
		validationNotes = append(validationNotes, storage.EditorialHoldNotePrefix+issue)
	}

	var notesJSON string
	if len(validationNotes) > 0 {
		quoted := make([]string, len(validationNotes))
		for i, n := range validationNotes {
			quoted[i] = fmt.Sprintf("%q", n)
		}
		notesJSON = "[" + strings.Join(quoted, ",") + "]"
	}

	draft := &storage.Draft{
		ID:              uuid.NewString(),
		Status:          storage.StatusPending,
		Score:           score,
		Source:          item.Source,
		SourceIDs:       fmt.Sprintf("[%q]", item.SourceID),
		BriefYAML:       cleanedYAML,
		ValidationNotes: notesJSON,
		CreatedAt:       time.Now(),
	}

	publish := p.autoPublish && p.publisher != nil && len(reviewIssues) == 0
	claimKey := ""
	if item.Discovery != nil {
		claimKey = ClaimKey(extraction)
	}
	// Index only product identity that survived grounding. Extraction remains
	// the authority for CVE context and claim keys, and source URL alias rows
	// remain unchanged.
	var groundedIdentity map[string]any
	if err := yaml.Unmarshal([]byte(cleanedYAML), &groundedIdentity); err != nil {
		return fmt.Errorf("reading grounded product identity: %w", err)
	}
	vendors := yamlStringList(groundedIdentity["affected_vendors"])
	products := yamlStringList(groundedIdentity["affected_products"])
	productFP := ProductFingerprint(vendors, products)
	var fingerprint string
	if extraction != nil {
		fingerprint = Fingerprint(vendors, products, effectiveVulnClass(item.Title, extraction))
	}
	indexEntries := contentIndexEntries(draft.ID, item, preCVEs, extraction, cleanedYAML)
	for i := range indexEntries {
		// URL alias rows have no title hash or product identity.
		if indexEntries[i].TitleHash != "" {
			indexEntries[i].ProductFingerprintHash = productFP
			indexEntries[i].FingerprintHash = fingerprint
		}
	}
	if err := p.db.CompleteDraftProcessing(storage.DraftProcessingResult{
		Draft: draft, SourceID: item.SourceID, SourceTitle: item.Title,
		ExpectedInputKey: key,
		Revision:         item.ContentRevision(), EvidenceKey: item.EvidenceRevision(),
		ContentIndex: indexEntries,
		Publish:      publish, ClaimKey: claimKey,
	}); err != nil {
		return fmt.Errorf("saving draft and completing processing: %w", err)
	}
	p.decisions.record(outcomeDraft)

	p.logger.Info("draft created", "draft_id", draft.ID, "source", item.Source, "title", item.Title)

	// The result and recovery intent are durable before external enqueueing.
	if p.autoPublish && p.publisher != nil {
		if len(reviewIssues) > 0 {
			p.logger.Warn("brief held for editorial review", "draft_id", draft.ID, "issues", reviewIssues)
			return nil
		}
		if err := p.enqueuePublicationIntent(storage.PublicationIntent{DraftID: draft.ID, BriefYAML: cleanedYAML, ClaimKey: claimKey, CompleteDraft: true}); err != nil {
			p.logger.Warn("auto-publish failed", "draft_id", draft.ID, "error", err)
			// Recovery replays the committed intent without rebuilding a draft.
			return nil
		}
		p.logger.Info("queued for publication", "draft_id", draft.ID)
	}

	return nil
}

// prepareCorrection validates a corrected brief and restates in it what code
// decides, as for an assembled brief. A vendor, a product or a list of kernel
// releases that a check of this candidate disputed stays out.
func (p *Pipeline) prepareCorrection(ctx context.Context, state *processingCandidate, repaired string) (briefYAML string, capped bool, err error) {
	item, extraction := state.Item, state.Extraction
	repaired, _ = backfillAffectedFromSources(item, extraction, repaired, disputedAffectedFields(state.GroundingRepairedIssues)...)
	repaired = injectSourceField(repaired, item.Source)
	repaired, err = ensureInitialSourceReference(repaired, item.URL)
	if err != nil {
		return "", false, fmt.Errorf("grounding repair source reference: %w", err)
	}
	briefYAML, _, capped, err = p.validator.validateWithDoSCap(repaired)
	if err != nil {
		return "", false, &InvalidBriefYAMLError{Err: fmt.Errorf("grounding repair validation: %w", err), Raw: repaired}
	}
	briefYAML, _ = p.iocVerifier.Verify(briefYAML)
	briefYAML, _ = p.cveVerifier.Verify(ctx, briefYAML)
	briefYAML = p.injectSourceRanges(briefYAML, item, extraction)
	briefYAML = p.injectReleaseList(briefYAML, state)
	briefYAML = p.normalizeSeverity(briefYAML, item, extraction)
	// A brief that lost a field it cannot be stored without is not worth a
	// recheck.
	if ValidateBriefContract(state.BriefYAML) == nil {
		if err := ValidateBriefContract(briefYAML); err != nil {
			return "", false, &InvalidBriefYAMLError{Err: fmt.Errorf("grounding repair: %w", err), Raw: repaired}
		}
	}
	return briefYAML, capped, nil
}

// quarantineKeptGroundingClaims ends a candidate whose repair kept a flagged
// claim, with the bookkeeping of a recheck that repeats a finding: the
// rejection outcome, the finding identities in the durable history and a
// rejected grounding event precede the quarantine, so audits and the
// repeated-finding guard read the same record either way.
func (p *Pipeline) quarantineKeptGroundingClaims(key string, state *processingCandidate, briefYAML string, attempts int, issues []string) error {
	p.decisions.record(outcomeRejectedUngrounded)
	state.GroundingIssueHistory, _ = trackGroundingIssueCycle(state.GroundingIssueHistory, issues)
	state.BriefYAML, state.Issues = briefYAML, issues
	state.GroundingRecheckFailed = true
	if err := p.saveCandidate(key, *state, time.Now().Add(p.groundingRetryDelay(attempts))); err != nil {
		return err
	}
	if err := p.candidateEvent(*state, key, "grounding", "rejected"); err != nil {
		return err
	}
	return p.candidateUngrounded(*state, briefYAML, &UngroundedBriefError{Attempts: attempts, Issues: issues})
}
