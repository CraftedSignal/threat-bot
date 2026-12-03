package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// Capture the exact post-cache request at the normal assembly boundary.
// The scheduler supplies this only while collecting independent work.
type assemblyBatchCaptureKey struct{}
type assemblyBatchCapture func(scraper.RawItem, *ExtractionResult, llm.Request) error
type assemblyBatchRecoveryKey struct{}
type assemblyBatchRecovery func(storage.SourceBatchWork) error
type assemblyBatchConsumeKey struct{}

var errAssemblyBatchDeferred = errors.New("assembly held for batch scheduling")

type structuredAssemblyKeyer interface {
	StructuredAssemblyKey(llm.Request, llm.CacheStore) (string, error)
}

type assemblyBatchSnapshot struct {
	Request  llm.Request
	Identity map[string]bool
}

// assemblyBatchCollector only reserves disjoint source snapshots. A previous
// snapshot always wins over a changed source until the paid work is settled.
type assemblyBatchCollector struct {
	p        *Pipeline
	keyer    structuredAssemblyKeyer
	blocked  map[string]bool
	requests []llm.Request
	works    []storage.SourceBatchWork
}

func newAssemblyBatchCollector(p *Pipeline, keyer structuredAssemblyKeyer) *assemblyBatchCollector {
	return &assemblyBatchCollector{p: p, keyer: keyer, blocked: map[string]bool{}}
}

func assemblyBatchIdentity(item scraper.RawItem, extraction *ExtractionResult) map[string]bool {
	return batchIdentity(item, extraction)
}

func (p *Pipeline) overlapsPendingAssembly(item scraper.RawItem) (bool, error) {
	identity := assemblyBatchIdentity(item, nil)
	keys := make([]string, 0, len(identity))
	for key := range identity {
		keys = append(keys, key)
	}
	return p.db.HasSourceBatchIdentity("assembly", keys)
}

func (c *assemblyBatchCollector) capture(item scraper.RawItem, extraction *ExtractionResult, request llm.Request) error {
	if request.Metadata.SourceID != item.SourceID || request.Metadata.Stage != "assembly" || !request.Structured || !request.JSON || request.Schema == nil {
		return fmt.Errorf("invalid source identity or schema for assembly batch")
	}
	identity := assemblyBatchIdentity(item, extraction)
	for key := range identity {
		if c.blocked[key] {
			return errAssemblyBatchDeferred
		}
	}
	key, err := c.keyer.StructuredAssemblyKey(request, c.p.db)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(assemblyBatchSnapshot{Request: request, Identity: identity})
	if err != nil {
		return err
	}
	want := storage.SourceBatchWork{SourceID: item.SourceID, Stage: "assembly", Revision: item.ContentRevision(), InputKey: c.p.processingInputKey(item), RequestKey: key, Payload: string(payload)}
	identities := make([]string, 0, len(identity))
	for identityKey := range identity {
		identities = append(identities, identityKey)
	}
	current, _, err := c.p.db.ClaimSourceBatchWorkWithIdentities(want, identities)
	if err != nil {
		return err
	}
	if current.SourceID == "" {
		return errAssemblyBatchDeferred
	}
	return c.captureExisting(current)
}

func (c *assemblyBatchCollector) captureExisting(current storage.SourceBatchWork) error {
	var saved assemblyBatchSnapshot
	if err := json.Unmarshal([]byte(current.Payload), &saved); err != nil || current.Stage != "assembly" || saved.Request.Metadata.SourceID != current.SourceID || saved.Request.Metadata.Stage != "assembly" || len(saved.Identity) == 0 {
		return fmt.Errorf("invalid durable assembly request snapshot")
	}
	savedKey, err := c.keyer.StructuredAssemblyKey(saved.Request, c.p.db)
	if err != nil || savedKey != current.RequestKey {
		return fmt.Errorf("durable assembly request no longer matches its model or cache policy")
	}
	for key := range saved.Identity {
		if c.blocked[key] {
			return errAssemblyBatchDeferred
		}
	}
	for key := range saved.Identity {
		c.blocked[key] = true
	}
	c.requests = append(c.requests, saved.Request)
	c.works = append(c.works, current)
	return nil
}

type assemblyBatchPrefetch interface {
	Prefetch(context.Context, []llm.Request)
	Cached(llm.Request, any) bool
}

// run keeps source ownership until a validated response is cached and its
// remote job is settled. A pending, invalid or interrupted result stays held.
func (c *assemblyBatchCollector) run(ctx context.Context, prefetch assemblyBatchPrefetch) (map[string]storage.SourceBatchWork, error) {
	settled := map[string]storage.SourceBatchWork{}
	if len(c.requests) == 0 {
		return settled, ctx.Err()
	}
	prefetch.Prefetch(ctx, c.requests)
	for i, request := range c.requests {
		if err := ctx.Err(); err != nil {
			return settled, err
		}
		var result generatedBrief
		if !prefetch.Cached(request, &result) {
			continue
		}
		ready, err := c.p.db.SourceBatchWorkReady(c.works[i])
		if err != nil {
			return settled, err
		}
		if ready {
			settled[c.works[i].SourceID] = c.works[i]
		}
	}
	return settled, nil
}
