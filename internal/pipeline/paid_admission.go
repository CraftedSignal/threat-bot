package pipeline

import (
	"context"
	"errors"
	"fmt"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

func (p *Pipeline) paidAdmissionClosed() bool { return p.admission != nil && p.admission.Closed() }
func (p *Pipeline) checkPaidAdmission() error {
	if p.paidAdmissionClosed() {
		return paidadmission.ErrDeferred
	}
	return nil
}

func (p *Pipeline) retainAdmissionItems(items []scraper.RawItem) ([]scraper.RawItem, error) {
	if p.admission == nil {
		return items, nil
	}
	if err := p.retainBatchItems(items); err != nil {
		if !errors.Is(err, storage.ErrIngestionBackpressure) {
			p.admission.Hold()
			return nil, fmt.Errorf("retaining source intake: %w", err)
		}
		retained, err := p.retainedBatchItems(items)
		if err != nil {
			return nil, err
		}
		p.logger.Warn("intake full; retaining source cursor while collecting paid work", "deferred", len(items)-len(retained), "retained", len(retained))
		return retained, nil
	}
	return items, nil
}

// collectPaidBatchResults recovers exact retained structured requests, then
// plans existing bounded quality/extraction requests. It never enters item
// processing or creates new work. Typed consumption owns final acceptance.
func (p *Pipeline) collectPaidBatchResults(ctx context.Context, items []scraper.RawItem) error {
	defer p.releasePrefetch()
	if err := p.collectPaidStructuredResults(ctx); err != nil {
		return err
	}
	for start := 0; start < len(items); start += prefetchChunkSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := append([]scraper.RawItem(nil), items[start:min(start+prefetchChunkSize, len(items))]...)
		plan := p.planPrefetch(ctx, chunk)
		collect := func(client llm.Prefetcher, reqs []llm.Request, quality bool) error {
			if client == nil {
				return nil
			}
			accept := func(req llm.Request) bool {
				if quality {
					var out QualityScore
					return client.Cached(req, &out)
				}
				var out ExtractionResult
				return client.Cached(req, &out)
			}
			var missing []llm.Request
			for _, req := range reqs {
				if err := ctx.Err(); err != nil {
					return err
				}
				if !accept(req) {
					missing = append(missing, req)
				}
			}
			if recovery, ok := client.(llm.Recoverer); ok && len(missing) > 0 {
				recovery.Recover(ctx, missing)
			}
			for _, req := range missing {
				if err := ctx.Err(); err != nil {
					return err
				}
				accept(req)
			}
			return nil
		}
		if err := collect(plan.quality, plan.qualityRequests, true); err != nil {
			return err
		}
		// Looking for an already-paid extraction does not admit a fresh extraction
		// or bypass quality when this source later resumes ordinary processing.
		for _, candidate := range plan.candidates {
			plan.extractionRequests = append(plan.extractionRequests, candidate.extraction)
		}
		if err := collect(plan.extraction, plan.extractionRequests, false); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (p *Pipeline) collectPaidStructuredResults(ctx context.Context) error {
	refs, err := p.db.ListBatchJobReferences()
	if err != nil {
		return err
	}
	// Production shares one prefetch client across stages. Keep the optional
	// clients distinct without assuming arbitrary Client values are comparable.
	clients := map[*llm.PrefetchClient]bool{}
	add := func(client llm.Client) {
		if client, ok := client.(*llm.PrefetchClient); ok {
			clients[client] = true
		}
	}
	add(p.llmClient)
	if p.grounding != nil {
		add(p.grounding.llm)
	}
	if p.assembler != nil {
		add(p.assembler.client)
	}
	for start := 0; start < len(refs); start += llm.MaxBatchRequests {
		if err := ctx.Err(); err != nil {
			return err
		}
		var keys []string
		for _, ref := range refs[start:min(start+llm.MaxBatchRequests, len(refs))] {
			keys = append(keys, ref.RequestKey)
		}
		for client := range clients {
			client.RecoverStructuredRequests(ctx, keys)
		}
	}
	return ctx.Err()
}
func (p *Pipeline) deferPaidWork(ctx context.Context, items []scraper.RawItem) error {
	return errors.Join(paidadmission.ErrDeferred, p.collectPaidBatchResults(ctx, items))
}
func (p *Pipeline) logPublicationFailure(message string, err error) {
	if p.paidAdmissionClosed() || errors.Is(err, paidadmission.ErrDeferred) {
		p.logger.Info("publication backpressure; paid work deferred")
		return
	}
	p.logger.Error(message, "error", err)
}
