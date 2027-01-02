package pipeline

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// Bound dependent work within a chunk: check, evidence correction, repair
// recheck, and their bounded rule/evidence subcalls. Anything still pending
// remains in the existing durable intake/checkpoint for a later round.
const maxStructuredBatchWaves = 8

type structuredBatchSnapshot struct {
	item       scraper.RawItem
	checkpoint storage.ProcessingCheckpoint
}

// Only the parent pipeline owns this state. Provider workers receive immutable
// requests; they never read candidates, deduplicate, or mutate publication state.
type structuredBatchWork struct {
	p         *Pipeline
	published *int
	pending   []scraper.RawItem
	blocked   map[string]bool
	snapshots map[string]structuredBatchSnapshot
	// Retain every observed pending snapshot until chunk exit, including when
	// a later wave is interrupted. CAS ignores completed or replaced work.
	scheduling map[string]storage.ProcessingCheckpoint
	// Items put back behind an unfinished one, with the checkpoint they wait on.
	putBack map[string]structuredBatchSnapshot
}

func newStructuredBatchWork(p *Pipeline, published *int) *structuredBatchWork {
	return &structuredBatchWork{p: p, published: published, blocked: map[string]bool{}, snapshots: map[string]structuredBatchSnapshot{}, scheduling: map[string]storage.ProcessingCheckpoint{}, putBack: map[string]structuredBatchSnapshot{}}
}

// schedule keeps unfinished work due for the next pass when the parent leaves,
// including on shutdown. An item that was put back has not used its turn: the
// queue serves a due retry once, and would serve it again only after everything
// else that waits.
func (w *structuredBatchWork) schedule() error {
	var errs []error
	for _, cp := range w.scheduling {
		errs = append(errs, w.p.schedulePendingCheckpoint(cp))
	}
	for _, waiting := range w.putBack {
		_, err := w.p.db.RearmProcessingCheckpointAfterDelivery(waiting.checkpoint, waiting.item.ContentRevision(), pendingCheckpointRetryAt())
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (w *structuredBatchWork) process(ctx context.Context, items []scraper.RawItem) error {
	for _, item := range items {
		if err := w.p.checkPaidAdmission(); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		var extraction *ExtractionResult
		cp, err := w.p.db.GetProcessingCheckpoint(item.SourceID)
		if err != nil {
			return err
		}
		if cp != nil {
			var state processingCandidate
			if yaml.Unmarshal([]byte(cp.Payload), &state) == nil {
				extraction = state.Extraction
			}
		}
		identity := newBatchIdentity(item, extraction)
		if identity.blockedBy(w.blocked) {
			w.pending = append(w.pending, item)
			if cp != nil {
				w.putBack[item.SourceID] = structuredBatchSnapshot{item, *cp}
			}
			// Carry the union forward: a later source may bridge two incidents.
			identity.block(w.blocked)
			continue
		}
		delete(w.putBack, item.SourceID)
		err = w.p.processItem(ctx, item)
		// Boolean merge-routing helpers retain operational deferrals rather
		// than return them. Their explicit checkpoint suspension still blocks
		// later overlapping candidates and participates in the grouped flush.
		if err == nil {
			cp, readErr := w.p.db.GetProcessingCheckpoint(item.SourceID)
			if readErr != nil {
				return readErr
			}
			if cp != nil {
				var state processingCandidate
				if yaml.Unmarshal([]byte(cp.Payload), &state) == nil && state.MergeBatchPending && !state.ReviewHold && state.PolicyKey == w.p.processingPolicyKey() {
					err = &llm.PendingBatchError{}
				}
			}
		}
		var pending *llm.PendingBatchError
		if errors.As(err, &pending) {
			cp, readErr := w.p.db.GetProcessingCheckpoint(item.SourceID)
			if readErr != nil {
				return readErr
			}
			if cp != nil {
				w.snapshots[item.SourceID] = structuredBatchSnapshot{item, *cp}
				if _, held := llm.BatchReviewWork(err); !held {
					w.scheduling[item.SourceID] = *cp
				} else {
					delete(w.scheduling, item.SourceID)
				}
				var state processingCandidate
				if yaml.Unmarshal([]byte(cp.Payload), &state) == nil {
					newBatchIdentity(state.Item, state.Extraction).block(w.blocked)
				}
			}
			identity.block(w.blocked)
			w.pending = append(w.pending, item)
			w.p.recordItemProcessingError(item, err)
			continue
		}
		if err != nil {
			if errors.Is(err, paidadmission.ErrDeferred) {
				return err
			}
			if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
				return ctxErr
			}
			w.p.recordItemProcessingError(item, err)
		}
		if w.p.autoPublish && w.p.publisher != nil {
			*w.published++
			if *w.published%flushBatchSize == 0 {
				w.p.flush("bundle flush failed")
			}
		}
	}
	return ctx.Err()
}

func (w *structuredBatchWork) resume(ctx context.Context, flush func(context.Context, func(llm.Request) bool) bool) error {
	for wave := 0; wave < maxStructuredBatchWaves && len(w.pending) > 0; wave++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := w.p.checkPaidAdmission(); err != nil {
			return err
		}
		if !flush(ctx, func(req llm.Request) bool {
			snapshot, ok := w.snapshots[req.Metadata.SourceID]
			return ok && w.p.structuredBatchEligible(ctx, snapshot.item, snapshot.checkpoint, req.Scope)
		}) {
			return ctx.Err()
		}
		items := w.pending
		w.pending, w.blocked, w.snapshots = nil, map[string]bool{}, map[string]structuredBatchSnapshot{}
		if err := w.process(ctx, items); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Revalidate unsent requests at flush, after other candidates may have changed
// their merge targets. An in-memory miss never deletes a prior paid association.
func (p *Pipeline) structuredBatchEligible(ctx context.Context, item scraper.RawItem, expected storage.ProcessingCheckpoint, scopes ...string) bool {
	if ctx.Err() != nil || p.paidAdmissionClosed() {
		return false
	}
	seen, err := p.db.HasSeenRevision(item.SourceID, item.ContentRevision())
	if err != nil || seen {
		return false
	}
	cp, err := p.db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil || cp.InputKey != expected.InputKey || cp.Payload != expected.Payload || !cp.RetryAt.Equal(expected.RetryAt) || time.Now().Before(cp.RetryAt) {
		return false
	}
	var state processingCandidate
	if yaml.Unmarshal([]byte(cp.Payload), &state) != nil || state.Item.SourceID != item.SourceID || state.ReviewHold || !p.currentCandidateEvidence(state) {
		return false
	}
	// The round scope binds the exact verified primary facts and checker view,
	// which can change independently of the source delivery/checkpoint bytes.
	for _, scope := range scopes {
		for _, segment := range strings.Split(scope, "/") {
			if strings.HasPrefix(segment, "grounding:") {
				digest, ok := p.groundingScopeDigest(state)
				if !ok || !strings.HasSuffix(segment, ":"+digest) {
					return false
				}
			}
		}
	}
	refreshed, err := p.refreshSourceEvidence(ctx, item)
	if err != nil || ctx.Err() != nil {
		return false
	}
	state.Item = refreshed
	if !p.currentCandidateEvidence(state) {
		return false
	}
	if state.MergeDraftID != "" {
		key, err := p.mergeTargetKey(state.MergeDraftID)
		if err != nil || key != state.MergeTargetKey {
			return false
		}
	}
	return ctx.Err() == nil && !p.paidAdmissionClosed()
}
