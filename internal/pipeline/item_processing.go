package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/sigma"
	"github.com/craftedsignal/threat-bot/internal/storage"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
)

func (p *Pipeline) processItem(ctx context.Context, item scraper.RawItem) (resultErr error) {
	if err := p.checkPaidAdmission(); err != nil {
		return err
	}
	item.Revision = item.ContentRevision()
	// Evidence of the source input as delivered, before any refresh.
	inputEvidence := item.EvidenceRevision()
	attemptID := uuid.NewString()
	ctx = llm.WithCallMetadata(ctx, llm.CallMetadata{SourceID: item.SourceID, AttemptID: attemptID})
	key := p.processingInputKey(item)
	seen, err := p.db.HasSeenRevision(item.SourceID, item.Revision)
	if err != nil {
		return fmt.Errorf("checking seen state: %w", err)
	}
	if seen {
		return nil
	}
	var splunkRevisionTarget *storage.ContentIndexEntry
	if _, valid := splunkDetectionSourcePath(item.Source, item.SourceID); valid {
		target, found, err := p.sourceRevisionTargetChecked(item)
		if err != nil {
			return fmt.Errorf("checking Splunk source revision: %w", err)
		}
		if found {
			splunkRevisionTarget = &target
		}
	}

	workStarted := false
	var mergeExtraction *ExtractionResult
	var groundingIssueHistory []string
	qualityRetryAttempts := 0
	var staleCheckpoint *storage.ProcessingCheckpoint
	defer func() {
		// Keep the previous checkpoint (and its normalized grounding findings)
		// until the replacement candidate is durable. A transient failure during
		// quality, extraction, or assembly must not reset the repeated-finding
		// guard on the next poll.
		if resultErr != nil || staleCheckpoint == nil {
			return
		}
		if err := p.db.DeleteProcessingCheckpointIfUnchanged(*staleCheckpoint); err != nil {
			p.logger.Warn("deleting completed stale processing checkpoint", "source_id", item.SourceID, "error", err)
		}
	}()
	defer func() {
		if !workStarted || errors.Is(resultErr, paidadmission.ErrDeferred) {
			return
		}
		outcome := "retained"
		if resultErr != nil {
			outcome = "error"
		} else if seen, _ := p.db.HasSeenRevision(item.SourceID, item.Revision); seen {
			outcome = "completed"
		}
		if err := p.db.RecordProcessingEvent(item.SourceID, key, attemptID, "process", outcome); err != nil {
			p.logger.Warn("recording processing history", "source_id", item.SourceID, "error", err)
		}
	}()
	cp, err := p.db.GetProcessingCheckpoint(item.SourceID)
	if err != nil {
		return fmt.Errorf("reading processing checkpoint: %w", err)
	}
	if cp != nil {
		var state processingCandidate
		if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
			return fmt.Errorf("decoding processing checkpoint: %w", err)
		}
		if state.Item.SourceID != item.SourceID {
			return fmt.Errorf("checkpoint source identity mismatch")
		}
		// Old Splunk checkpoints may already contain paid assembly from before
		// commit-independent source matching. Hold those before policy or input
		// invalidation can discard the candidate or start another model call.
		if splunkRevisionTarget != nil {
			if target := *splunkRevisionTarget; target.DraftID != "" {
				if state.ReviewHold && state.RebuildDraftID == target.DraftID && cp.InputKey == key && state.PolicyKey == p.processingPolicyKey() {
					return p.ensureSplunkRevisionVisible(key, state)
				}
				candidate := state.BriefYAML
				if cp.InputKey != key || state.PolicyKey != p.processingPolicyKey() || state.Stage != "" || state.ClaimAssessment != nil || state.MergeDraftID != "" || candidate == "" {
					previous := state.PreviousReviewCheckpoint
					superseded := append([]scraper.RawItem(nil), state.SupersededReviewInputs...)
					if previous == "" {
						previous = cp.Payload
					} else if cp.InputKey != key {
						superseded = append(superseded, state.Item)
					}
					state = processingCandidate{Item: item, AttemptID: attemptID, PreviousReviewCheckpoint: previous, SupersededReviewInputs: superseded}
					candidate = item.Content
				}
				state.RebuildDraftID = target.DraftID
				state.Item.Revision = item.Revision
				return p.holdSplunkRevision(key, state, candidate)
			}
		}
		if state.Stage != "" || state.ClaimAssessment != nil {
			return p.resumeDiscoveryClaim(ctx, key, item, attemptID, *cp, state)
		}
		if state.QualityRetry {
			// A retained critical disclosure holds only a deadline. Until it
			// passes, unchanged input has nothing new to score.
			if state.PolicyKey == p.processingPolicyKey() && cp.InputKey == key && time.Now().Before(cp.RetryAt) {
				return nil
			}
			qualityRetryAttempts = state.QualityRetryAttempts
			staleCheckpoint = cp
		} else if state.PolicyKey == p.processingPolicyKey() {
			if state.sourceRefreshDeferred(key) {
				return nil
			}
			if state.MergeDraftID == "" && state.GroundingFailure == nil && cp.InputKey == key && time.Now().Before(cp.RetryAt) {
				return nil
			}
			refreshed, refreshErr := p.refreshSourceEvidence(ctx, item)
			if refreshErr != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return ctxErr
				}
				return p.deferSourceRefresh(*cp, state, key, refreshErr)
			}
			item = refreshed
			targetMatches := true
			if state.MergeDraftID != "" {
				targetKey, targetErr := p.mergeTargetKey(state.MergeDraftID)
				if targetErr != nil && !errors.Is(targetErr, errMergeTargetMissing) {
					return fmt.Errorf("reading merge target; retaining candidate and budget: %w", targetErr)
				}
				targetMatches = targetErr == nil && targetKey == state.MergeTargetKey
			}
			if !targetMatches && state.ReviewHold && state.MergeDraftID != "" && state.MergeRejectedDigest != "" && state.Extraction != nil && state.MergeOriginalExtraction != nil && p.processingKey(item) == state.EvidenceKey {
				preserved, probeErr := p.preserveHeldMerge(ctx, item, state, *cp)
				if probeErr != nil {
					return fmt.Errorf("revalidating held merge: %w", probeErr)
				}
				if preserved {
					return nil
				}
				// Missing, changed, or ambiguous review falls through to the
				// existing target-change path.
			}
			// Pending merge work retains its reserved round across target-only
			// edits. Routing below still selects the current target, and the merge
			// recomputes relevance and its applied delta before consuming a result.
			if p.processingKey(item) == state.EvidenceKey && (targetMatches || state.pendingMerge()) {
				if state.GroundingFailure != nil {
					if state.GroundingFailure.Kind == sploitusPoCRecheckBudgetHold || state.GroundingFailure.Kind == cnaEndpointRecheckBudgetHold {
						return durableGroundingHoldError{err: fmt.Errorf("%s", state.GroundingFailure.Detail)}
					}
					if err := p.refreshHeldGroundingEvidence(ctx, state); err != nil {
						if ctxErr := ctx.Err(); ctxErr != nil {
							return ctxErr
						}
						// The primary record is unavailable, not changed: keep
						// the hold and retry after the source outage delay.
						return p.deferSourceRefresh(*cp, state, key, err)
					}
					if !p.groundingFailureHeld(state) {
						if err := p.db.ClearGroundingAttempts(item.SourceID); err != nil {
							return err
						}
						state.GroundingFailure = nil
						state.GroundingContractRecovery = nil
						cp.RetryAt = time.Time{}
					}
				}
				// Article and held-primary refresh share one outage backoff.
				// Clear it only after both required stages have succeeded.
				delete(state.RefreshRetries, key)
				delete(state.RefreshRetryAttempts, key)
				if !p.currentCandidateEvidence(state) {
					// An earlier release changed the stored copy when it saved it.
					// A check is sent only while that copy matches the evidence, so
					// the noted one never went out. The item at hand is that
					// evidence, as its key shows: keep it and note the check anew.
					state.Item = item
					state.clearGroundingRequest()
				}
				state.Item.Revision = item.Revision
				state.Item.UpdatedAt = item.UpdatedAt
				state.PinnedInput = inputEvidence
				if err := p.saveCandidate(key, state, cp.RetryAt); err != nil {
					return err
				}
				if state.ReviewHold {
					if state.MergeDraftID != "" {
						return p.ensureMergeReviewVisible(key, state, strings.Join(state.Issues, "; "))
					}
					if state.RebuildDraftID != "" {
						return p.ensureDraftRebuildVisible(state)
					}
					return nil
				}
				if p.groundingFailureHeld(state) {
					proceed, err := p.prepareContractRecovery(key, &state, cp.RetryAt)
					if err != nil || !proceed {
						return err
					}
				} else if time.Now().Before(cp.RetryAt) {
					return nil
				}
				workStarted = true
				state.AttemptID = attemptID
				if state.MergeDraftID == "" {
					if done, err := p.routeResumedCandidate(ctx, key, item, &state); done || err != nil {
						return err
					}
					// A refused merge leaves no checkpoint; keep the paid candidate.
					if err := p.saveCandidate(key, state, cp.RetryAt); err != nil {
						return err
					}
					p.logger.Info("resuming validated candidate", "source_id", item.SourceID, "stage", "grounding")
					return p.processCandidate(ctx, key, state)
				}
				if state.Extraction == nil {
					return fmt.Errorf("merge checkpoint has no extraction")
				}
				mergeExtraction = cloneExtraction(state.Extraction)
				p.logger.Info("resuming merge candidate", "source_id", item.SourceID, "draft_id", state.MergeDraftID, "stage", "merge_assessment")
			} else {
				// Evidence changes require a fresh brief and grounding check, but
				// they must not erase the same unresolved product-level finding.
				// Carry only normalized issue identities; never reuse a verdict
				// or repaired brief from the old evidence.
				if state.GroundingFindingPolicy == groundingFindingPolicyVersion {
					groundingIssueHistory = append([]string(nil), state.GroundingIssueHistory...)
				}
				if len(groundingIssueHistory) > 0 {
					staleCheckpoint = cp
				} else if mergeExtraction == nil {
					// Preserve the established invalidation semantics for ordinary
					// checkpoints. Only checkpoints carrying repeated-finding state
					// need to survive an interrupted rebuild.
					if err := p.db.DeleteProcessingCheckpoint(item.SourceID); err != nil {
						return err
					}
				}
				p.logger.Info("source evidence or merge target changed; rebuilding candidate", "source_id", item.SourceID)
			}
		} else if mergeExtraction == nil {
			// A policy transition has always invalidated the checkpoint before
			// reevaluation; retain that behavior because its cached candidate
			// may violate the new publication or evidence contract.
			if err := p.db.DeleteProcessingCheckpoint(item.SourceID); err != nil {
				return err
			}
		}
	}

	if splunkRevisionTarget != nil {
		state := processingCandidate{Item: item, AttemptID: attemptID, RebuildDraftID: splunkRevisionTarget.DraftID}
		return p.holdSplunkRevision(key, state, item.Content)
	}

	if mergeExtraction == nil {
		if target, ok := p.sourceRevisionTarget(item); ok && p.sourceRevisionUnchanged(item, target) {
			p.logger.Info("source revision keeps its canonical brief's source text", "source_id", item.SourceID, "draft_id", target.DraftID)
			return p.markSeen(item)
		}
	}

	workStarted = true
	// A new policy or evidence revision starts a new bounded repair budget.
	if err := p.checkPaidAdmission(); err != nil {
		return err
	}
	if err := p.db.ClearGroundingAttempts(item.SourceID); err != nil {
		return err
	}
	p.decisions.record(outcomeProcessed)
	p.logger.Info("processing item", "source_id", item.SourceID, "source", item.Source, "title", item.Title)
	reviewBinding, err := p.currentDiscoveryReview(item)
	if err != nil {
		return err
	}
	var sourceRefreshErr error
	item, sourceRefreshErr = p.refreshSourceEvidence(ctx, item)
	if err := ctx.Err(); err != nil {
		return err
	}
	pinnedInput := ""
	if sourceRefreshErr == nil {
		pinnedInput = inputEvidence
	}
	if reused, err := p.completedDiscoveryEvidence(item, reviewBinding, sourceRefreshErr == nil); reused || err != nil {
		return err
	}
	if sourceRefreshErr == nil {
		unchanged, err := p.db.SeenEvidenceMatches(item.SourceID, item.EvidenceRevision())
		if err != nil {
			return err
		}
		if unchanged {
			p.logger.Info("source update has unchanged evidence", "source_id", item.SourceID)
			return p.markSeen(item)
		}
	}

	routing, done, err := p.routePreExtraction(ctx, key, processingCandidate{AttemptID: attemptID, Item: item, Extraction: mergeExtraction, PinnedInput: pinnedInput})
	if done || err != nil {
		return err
	}
	dedupDecision, preCVEs := routing.Decision, routing.PreCVEs
	dedupEntries, rebuildDraftID := routing.Entries, routing.RebuildDraftID

	// Pre-filter: skip items with very short content even after enrichment.
	// Exploit trackers (exploit-db, sploitus) build their own structured content
	// and are exempt — their custom scrapers guarantee adequate content length.
	if len(strings.TrimSpace(item.Content)) < 100 && item.SigmaRule == nil && !isExploitTracker(item.Source) {
		if rebuildDraftID != "" {
			return p.holdDraftRebuild(key, processingCandidate{AttemptID: attemptID, Item: item, RebuildDraftID: rebuildDraftID, PinnedInput: pinnedInput}, item.Content, "source correction has insufficient evidence for an automatic rebuild")
		}
		p.logger.Info("skipping thin content", "source_id", item.SourceID, "len", len(item.Content))
		if err := p.markSeen(item); err != nil {
			return fmt.Errorf("recording seen item: %w", err)
		}
		return nil
	}

	// Pre-filter: skip low-value vulnerability classes (e.g. ReDoS) that
	// rarely produce actionable detection intelligence. Only filter new items —
	// if the dedup system flagged this as an update (severity upgrade, exploit
	// disclosure, etc.), let it through.
	if dedupDecision == DedupNew {
		if label := isLowValueItem(item); label != "" {
			p.logger.Info("skipping low-value item", "source_id", item.SourceID, "label", label, "title", item.Title)
			// Still index CVEs so that future updates (e.g. severity upgrade,
			// exploit disclosure) can be detected by the dedup system.
			p.indexLowValueCVEs(item, preCVEs)
			if err := p.markSeen(item); err != nil {
				return fmt.Errorf("recording seen item: %w", err)
			}
			return nil
		}
		if label := isInformationalItem(item); label != "" {
			p.logger.Info("skipping informational item", "source_id", item.SourceID, "label", label, "title", item.Title)
			if err := p.markSeen(item); err != nil {
				return fmt.Errorf("recording seen item: %w", err)
			}
			return nil
		}
	}

	// Explicitly configured noisy sources must show deterministic evidence
	// before spending a quality-gate LLM call. Unconfigured sources are
	// unchanged, and rejected items are terminally marked seen.
	if signalScore, pass := meetsSourceSignalThreshold(item, p.sourceSignalThresholds); !pass {
		p.logger.Info("skipping low-signal item", "source_id", item.SourceID, "source", item.Source, "signal_score", signalScore, "threshold", p.sourceSignalThresholds[item.Source])
		if err := p.markSeen(item); err != nil {
			return fmt.Errorf("recording seen item: %w", err)
		}
		return nil
	}

	// Quality gate with source confidence weighting.
	confidence := p.getSourceConfidence(item.Source)
	if err := p.checkPaidAdmission(); err != nil {
		return err
	}
	rawScore, pass, err := p.quality.Evaluate(llm.WithCallMetadata(ctx, llm.CallMetadata{Stage: "quality"}), item)
	if err != nil {
		return fmt.Errorf("quality gate: %w", err)
	}
	if err := p.checkPaidAdmission(); err != nil {
		return err
	}
	// Apply confidence multiplier: adjustedScore = rawScore * (0.5 + confidence * 0.5)
	// confidence=1.0 → full score, 0.5 → 75%, 0.0 → 50%
	score := adjustedQualityScore(rawScore, confidence)
	pass = pass && score >= p.quality.threshold
	p.logger.Info("quality score", "source_id", item.SourceID, "raw_score", rawScore, "adjusted_score", score, "confidence", confidence, "pass", pass)

	if !pass {
		if rebuildDraftID != "" {
			return p.holdDraftRebuild(key, processingCandidate{AttemptID: attemptID, Item: item, RebuildDraftID: rebuildDraftID, PinnedInput: pinnedInput}, item.Content, "source correction did not meet the quality threshold")
		}
		if retryCriticalQualityRejection(item, time.Now()) {
			return p.retainCriticalDisclosure(key, attemptID, item, score, qualityRetryAttempts+1)
		}
		if err := p.markSeen(item); err != nil {
			return fmt.Errorf("recording seen item: %w", err)
		}
		return nil
	}
	p.decisions.record(outcomePassedQuality)

	// Extract IOCs, TTPs, and other threat data from narrative sources.
	var extraction *ExtractionResult
	if mergeExtraction != nil {
		extraction = cloneExtraction(mergeExtraction)
	} else if item.SigmaRule == nil {
		var extractErr error
		extraction, extractErr = p.extractor.Extract(llm.WithCallMetadata(ctx, llm.CallMetadata{Stage: "extraction"}), item)
		if errors.Is(extractErr, paidadmission.ErrDeferred) {
			return extractErr
		}
		if err := p.checkPaidAdmission(); err != nil {
			return err
		}
		if extractErr != nil {
			if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(extractErr, ctxErr) {
				return ctxErr
			}
			var pending *llm.PendingBatchError
			if errors.As(extractErr, &pending) {
				return fmt.Errorf("extraction deferred: %w", extractErr)
			}
			p.logger.Warn("extraction failed, continuing without", "source_id", item.SourceID, "error", extractErr)
		}
	}
	state := processingCandidate{AttemptID: attemptID, Item: item, Extraction: extraction, PreCVEs: preCVEs, Score: score, Confidence: confidence, GroundingIssueHistory: groundingIssueHistory, GroundingFindingPolicy: groundingFindingPolicyVersion, RebuildDraftID: rebuildDraftID, PinnedInput: pinnedInput}
	return p.finishExtractedItem(ctx, key, state, dedupDecision, dedupEntries)
}

type preExtractionRouting struct {
	Decision       DedupDecision
	PreCVEs        []string
	Entries        []storage.ContentIndexEntry
	RebuildDraftID string
}

// Fresh work and pre-assembly resumes must use the same current routing. A
// newly covered source can finish without another checker; a new merge still
// passes the ordinary relevance, delta-grounding and target/review gates.
func (p *Pipeline) routePreExtraction(ctx context.Context, key string, state processingCandidate) (preExtractionRouting, bool, error) {
	item := state.Item
	decision, cves, entries := p.dedup.CheckPreExtraction(item)
	routing := preExtractionRouting{Decision: decision, PreCVEs: cves, Entries: entries}
	routing.RebuildDraftID = p.draftRebuildTarget(item, decision, entries)
	if routing.RebuildDraftID != "" && item.Source == "nvd" && item.CorroborationOnly {
		state.RebuildDraftID = routing.RebuildDraftID
		// This is an editorial correction hold, not a claim retry stage.
		state.Stage, state.ClaimAssessment = "", nil
		return routing, true, p.holdDraftRebuild(key, state, item.Content, "NVD source correction downgrades or retracts the record; canonical claims require review")
	}
	if routing.RebuildDraftID != "" && p.isSourceRevisionTarget(item, routing.RebuildDraftID) {
		// Any rebuilt narrative would be held as a conflicting correction, so
		// hold the revised evidence before paying for the rebuild.
		state.RebuildDraftID = routing.RebuildDraftID
		state.Stage, state.ClaimAssessment = "", nil
		return routing, true, p.holdDraftRebuild(key, state, item.Content, sourceRevisionHoldReason)
	}
	if decision == DedupNew && item.CorroborationOnly {
		p.logger.Info("skipping unmatched corroboration-only item", "source_id", item.SourceID, "source", item.Source)
		if err := p.markSeen(item); err != nil {
			return routing, true, fmt.Errorf("recording seen item: %w", err)
		}
		return routing, true, nil
	}
	if decision == DedupSkip {
		p.logger.Info("skipping cross-source duplicate", "source_id", item.SourceID, "matched_draft", entries[0].DraftID)
		if err := p.markSeen(item); err != nil {
			return routing, true, fmt.Errorf("recording seen item: %w", err)
		}
		return routing, true, nil
	}
	if decision == DedupMerge && routing.RebuildDraftID == "" {
		targetID := entries[0].DraftID
		extraction := cloneExtraction(state.Extraction)
		var extractErr error
		if state.Extraction == nil {
			extraction, extractErr = p.extractor.Extract(llm.WithCallMetadata(ctx, llm.CallMetadata{Stage: "extraction"}), item)
		}
		if errors.Is(extractErr, paidadmission.ErrDeferred) {
			return routing, true, extractErr
		}
		if err := p.checkPaidAdmission(); err != nil {
			return routing, true, err
		}
		if extractErr != nil {
			if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(extractErr, ctxErr) {
				return routing, true, ctxErr
			}
			return routing, true, fmt.Errorf("merge extraction unavailable; retaining source for retry: %w", extractErr)
		}
		err := p.mergeIntoDraft(ctx, targetID, extraction, item)
		if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
			return routing, true, ctxErr
		}
		switch {
		case err == nil:
			p.logger.Info("merged into thin draft", "source_id", item.SourceID, "draft_id", targetID)
		case errors.Is(err, errMergeReviewRequired):
			return routing, true, nil
		case errors.Is(err, errMergeRelevanceUnavailable):
			return routing, true, fmt.Errorf("merge assessment unavailable; retaining source for retry: %w", err)
		case errors.Is(err, errMergeNotRelevant) && !item.CorroborationOnly:
			p.logger.Info("merge into thin draft refused; processing as new item", "source_id", item.SourceID, "draft_id", targetID, "error", err)
			routing.Decision = DedupNew
		default:
			p.logMergeFailure("merge into thin draft failed", err, "source_id", item.SourceID, "draft_id", targetID)
		}
		if routing.Decision != DedupNew {
			if err := p.markSeen(item); err != nil {
				return routing, true, fmt.Errorf("recording seen item: %w", err)
			}
			return routing, true, nil
		}
	}
	if routing.Decision == DedupUpdate {
		p.logger.Info("processing CVE update", "source_id", item.SourceID, "cves", cves)
	}
	return routing, false, nil
}

// routeExtractedDuplicate gives an extracted candidate its duplicate routing: the
// post-extraction match, roundup and campaign folding, and the DedupUpdate merge.
// done reports that the item was consumed or retained and the caller stops; the
// returned rebuild target is the draft a new brief must replace, if any.
func (p *Pipeline) routeExtractedDuplicate(ctx context.Context, state processingCandidate, dedupDecision DedupDecision, dedupEntries []storage.ContentIndexEntry) (rebuildDraftID string, done bool, err error) {
	item, extraction := state.Item, state.Extraction
	preCVEs, rebuildDraftID := state.PreCVEs, state.RebuildDraftID
	// Post-extraction dedup: confirm subject CVEs and use the
	// vendor+product+class fingerprint fallback. On a skip, append the
	// new source URL to the original draft's notes so the canonical
	// brief still records that this source corroborated it.
	if extraction != nil && dedupDecision == DedupNew {
		postDecision, postEntries := p.dedup.CheckPostExtraction(item, extraction)
		rebuildDraftID = p.draftRebuildTarget(item, postDecision, postEntries)
	}
	if extraction != nil && dedupDecision == DedupNew && rebuildDraftID == "" {
		handled := p.handlePostExtractionDedup(ctx, item, extraction, preCVEs)
		if err := ctx.Err(); err != nil {
			return rebuildDraftID, true, err
		}
		if handled {
			return rebuildDraftID, true, nil
		}
		// Roundup consolidation (gated, off by default): fold a patch-cycle
		// vendor's monthly CVEs into one brief instead of one brief per CVE.
		handled = p.routeToRoundup(ctx, item, extraction)
		if err := ctx.Err(); err != nil {
			return rebuildDraftID, true, err
		}
		if handled {
			return rebuildDraftID, true, nil
		}
		// Campaign consolidation (gated, off by default): fold sightings of a
		// known campaign family (ClickFix, Shai-Hulud) into one umbrella brief.
		handled = p.routeToCampaign(ctx, item, extraction)
		if err := ctx.Err(); err != nil {
			return rebuildDraftID, true, err
		}
		if handled {
			return rebuildDraftID, true, nil
		}
	}

	// DedupUpdate path: pre-extraction flagged this item as carrying new
	// exploitation, patch, or severity signal for an already-indexed CVE.
	// Merge into the existing draft instead of assembling a parallel brief
	// that would fragment coverage of the same CVE. Falls through to new
	// draft creation only if every merge attempt fails (e.g. draft deleted).
	if extraction != nil && dedupDecision == DedupUpdate && len(dedupEntries) > 0 && rebuildDraftID == "" {
		for _, e := range dedupEntries {
			if e.DraftID == "" {
				continue
			}
			if err := p.mergeIntoDraft(ctx, e.DraftID, extraction, item); err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
					return rebuildDraftID, true, ctxErr
				}
				if errors.Is(err, errMergeReviewRequired) {
					return rebuildDraftID, true, nil
				}
				if errors.Is(err, errMergeRelevanceUnavailable) {
					return rebuildDraftID, true, fmt.Errorf("update merge assessment unavailable; retaining source for retry: %w", err)
				}
				p.logMergeFailure("DedupUpdate merge failed, will create new draft", err,
					"source_id", item.SourceID, "draft_id", e.DraftID)
				break
			}
			p.logger.Info("DedupUpdate: merged exploit/patch signal into existing draft",
				"source_id", item.SourceID, "draft_id", e.DraftID)
			p.indexContent(e.DraftID, item, preCVEs, extraction)
			if err := p.markSeen(item); err != nil {
				return rebuildDraftID, true, fmt.Errorf("recording seen item: %w", err)
			}
			return rebuildDraftID, true, nil
		}
	}

	return rebuildDraftID, false, nil
}

// routeResumedCandidate gives a candidate resumed from its checkpoint the
// duplicate decision a fresh candidate with the same extraction would get now.
// Several sources about one hot CVE wait on batch jobs at the same time; the
// first to finish creates the brief, and without this check each later one
// creates another. It spends nothing: it reads the checkpointed extraction.
// done reports that the item was consumed or retained and the caller stops.
// A candidate that already produced a draft, or that rebuilds one, resumes as
// before: its own draft is not a duplicate of itself.
func (p *Pipeline) routeResumedCandidate(ctx context.Context, key string, item scraper.RawItem, state *processingCandidate) (done bool, err error) {
	if state.RebuildDraftID != "" {
		return false, nil
	}
	owns, err := p.ownsDraft(item)
	if err != nil {
		return true, fmt.Errorf("checking for the candidate's own draft: %w", err)
	}
	if owns {
		return false, nil
	}
	// Route the refreshed item, as the fresh path does: its checkpoints must
	// compare equal to the evidence the next delivery refreshes.
	routed := *state
	routed.Item = item
	routing, done, err := p.routePreExtraction(ctx, key, routed)
	if err == nil && !done {
		routed.RebuildDraftID = routing.RebuildDraftID
		state.RebuildDraftID, done, err = p.routeExtractedDuplicate(ctx, routed, routing.Decision, routing.Entries)
	}
	if err != nil || done {
		if err == nil {
			// A consumed item must not keep the grounding rounds of its checkpoint.
			if seen, seenErr := p.db.HasSeenRevision(item.SourceID, item.Revision); seenErr == nil && seen {
				err = p.db.ClearGroundingAttempts(item.SourceID)
			}
		}
		return true, err
	}
	return false, nil
}

// ownsDraft reports whether the item's source already produced a draft: one
// whose first source is the item itself. Later sources only join a draft.
func (p *Pipeline) ownsDraft(item scraper.RawItem) (bool, error) {
	entries, err := p.db.FindBySourceID(item.SourceID)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if entry.DraftID == "" {
			continue
		}
		draft, err := p.db.GetDraft(entry.DraftID)
		if err != nil {
			return false, err
		}
		var sourceIDs []string
		if draft != nil && json.Unmarshal([]byte(draft.SourceIDs), &sourceIDs) == nil && len(sourceIDs) > 0 && sourceIDs[0] == item.SourceID {
			return true, nil
		}
	}
	return false, nil
}

// Continue only after quality and extraction have succeeded. Claim checkpoints
// resume here; their empty BriefYAML must never enter processCandidate.
func (p *Pipeline) finishExtractedItem(ctx context.Context, key string, state processingCandidate, dedupDecision DedupDecision, dedupEntries []storage.ContentIndexEntry) error {
	item, extraction := state.Item, state.Extraction
	// Look up related sigma rules for context.
	var sigmaRules []sigma.Rule
	if item.SigmaRule != nil {
		sigmaRules = append(sigmaRules, sigma.Rule{
			ID:        item.SigmaRule.ID,
			Title:     item.SigmaRule.Title,
			Tags:      item.SigmaRule.Tags,
			Level:     item.SigmaRule.Level,
			LogSource: sigma.LogSource(item.SigmaRule.LogSource),
			Detection: item.SigmaRule.Detection,
			RawYAML:   item.Content,
		})
	}

	if item.Discovery != nil && extraction != nil {
		proceed, err := p.assessDiscoveryClaim(ctx, key, &state)
		if err != nil || !proceed {
			return err
		}
	}
	if item.Discovery != nil {
		var assessment *ClaimAssessment
		if extraction != nil {
			assessment = extraction.ClaimAssessment
		}
		claimKey := ClaimKey(extraction)
		if claimKey != "" {
			assessmentJSON, _ := json.Marshal(assessment)
			candidateStatus := "below_gate"
			if !item.Discovery.ContextComplete {
				candidateStatus = "resolve_pending"
			}
			if err := p.db.UpsertRumourCandidate(&storage.RumourCandidate{ClaimKey: claimKey, SourceIDs: []string{item.SourceID}, SourceURLs: []string{item.URL}, AssessmentJSON: string(assessmentJSON), Status: candidateStatus, LastSeen: time.Now().UTC()}); err != nil {
				return fmt.Errorf("persisting rumour candidate: %w", err)
			}
		} else {
			return fmt.Errorf("social discovery extraction produced no stable claim key")
		}
		if ok, reason := PublishableRumour(item, assessment); !ok {
			p.logger.Info("holding social rumour below likely gate", "source_id", item.SourceID, "reason", reason)
			if item.Discovery.ContextComplete {
				if err := p.markSeen(item); err != nil {
					return fmt.Errorf("recording seen item: %w", err)
				}
			}
			return nil
		}
	}

	// Recover CVE briefs whose source never named an affected vendor/product
	// (they would otherwise be dropped by isGenericCVEBrief). Infer the fields
	// from the item before the brief is assembled so the value flows into the
	// draft, the dedup/routing fingerprints, and every emitted feed.
	if extraction != nil {
		applyVendorProductFallback(ctx, p.llmClient, p.logger, item, extraction)
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	rebuildDraftID, done, err := p.routeExtractedDuplicate(ctx, state, dedupDecision, dedupEntries)
	if done || err != nil {
		return err
	}

	briefYAML, err := p.assembleWithVerifiedEvidence(llm.WithCallMetadata(ctx, llm.CallMetadata{Stage: "assembly"}), item, extraction, sigmaRules)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
			return ctxErr
		}
		var invalid *InvalidBriefYAMLError
		if errors.As(err, &invalid) {
			return p.quarantineInvalidBrief(item, invalid)
		}
		return fmt.Errorf("brief assembly: %w", err)
	}
	state.Item, state.Extraction = item, extraction
	state.BriefYAML, state.RebuildDraftID = briefYAML, rebuildDraftID
	state.Stage, state.ClaimAssessment = "", nil
	if p.paidAdmissionClosed() {
		if err := p.saveCandidate(key, state, time.Time{}); err != nil {
			return err
		}
		return paidadmission.ErrDeferred
	}
	return p.processCandidate(ctx, key, state)
}
