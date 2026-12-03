package llm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sync"
	"time"
)

// Request is one model call as a caller makes it: what Generate is given, or
// what GenerateJSON is given when JSON is set.
type Request struct {
	Prompt string
	System string
	JSON   bool
	// Structured selects the same constrained wire format as GenerateStructured.
	// Schema on its own still identifies an unconstrained GenerateJSON result.
	Structured bool
	// AttemptToken scopes a future factual evaluation to one durable attempt;
	// it is an internal identity and is never included in the provider request.
	AttemptToken string
	// Schema identifies the expected decoded JSON shape in the persistent cache.
	// GenerateJSON keeps its existing wire format; schema-constrained generation uses GenerateStructured.
	Schema   *Schema
	Metadata CallMetadata
}

func (r Request) vertexRequest() vertexRequest {
	if r.Structured {
		return newStructuredVertexRequest(r.Prompt, r.System, r.Schema)
	}
	mime := ""
	if r.JSON {
		mime = jsonMIMEType
	}
	return newVertexRequest(r.Prompt, r.System, mime)
}

// requestKey identifies a request by what the model is asked: the response
// type, the system instruction and the prompt text. It is computed from the
// request struct rather than from encoded bytes, so a request echoed back in
// batch output (which does not keep our key order) gets the key it was sent
// under.
func requestKey(req vertexRequest) string {
	h := sha256.New()
	// hash.Hash.Write never fails.
	field := func(s string) { _, _ = fmt.Fprintf(h, "%d:%s", len(s), s) }

	mime := ""
	if req.GenerationConfig != nil {
		mime = req.GenerationConfig.ResponseMIMEType
	}
	field(mime)
	// Only schema-constrained requests carry the field, so the keys of plain
	// and JSON requests are what they have always been.
	if req.GenerationConfig != nil && req.GenerationConfig.ResponseSchema != nil {
		field(schemaKey(req.GenerationConfig.ResponseSchema))
	}
	field(joinText(req.SystemInstruction))
	for _, c := range req.Contents {
		field(joinText(&c))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func joinText(c *vertexContent) string {
	if c == nil {
		return ""
	}
	text := ""
	for _, p := range c.Parts {
		text += p.Text
	}
	return text
}

// Prefetcher is a Client that can answer requests ahead of time. Calls made
// after Prefetch are served from memory when their request matches one that
// was prefetched, and go to the live model otherwise.
type Prefetcher interface {
	Client
	// Prefetch answers reqs in one go and returns when they are answered or
	// the attempt has been given up. It never fails: whatever is left
	// unanswered runs live.
	Prefetch(ctx context.Context, reqs []Request)
	// Cached decodes the prefetched answer to a JSON request into out. It
	// reports false, leaving out untouched, when there is none. It never
	// calls the live model.
	Cached(req Request, out any) bool
	// Release drops everything prefetched.
	Release()
}

// StructuredAssemblyPrefetcher exposes an exact paid-request key only when
// its cache, job ownership and caller's source fence share one durable store.
type StructuredAssemblyPrefetcher interface {
	Prefetcher
	StructuredAssemblyKey(Request, CacheStore) (string, error)
}

// batchRunner answers requests offline and returns the answer text by request key.
type batchRunner interface {
	run(ctx context.Context, reqs []Request) (map[string]string, error)
}

type prefetchedAnswer struct {
	text    string
	batchID uint64 // zero means the durable cache, not a returned batch result
}

// PrefetchClient wraps a live Client with an in-memory cache of answers
// fetched through a batch job. It sits outside any health tracking wrapper, so
// cache hits are not counted as live calls.
type PrefetchClient struct {
	live       Client
	runner     batchRunner
	maxPrompts int
	minPrompts int
	logger     *slog.Logger
	model      string
	store      CacheStore
	pending    map[string]error

	mu           sync.Mutex
	answers      map[string]prefetchedAnswer
	batchResults map[uint64]struct{}
	served       map[uint64]struct{}
	nextBatchID  uint64
	requested    int
}

var _ Prefetcher = (*PrefetchClient)(nil)

// NewPrefetchClient wraps live. At most maxPrompts requests go into one batch;
// the rest run live.
func NewPrefetchClient(live Client, batch *VertexBatch, maxPrompts int, logger *slog.Logger) *PrefetchClient {
	c := newPrefetchClient(live, batch, maxPrompts, logger)
	if cached, ok := live.(*cachedClient); ok {
		c.WithCache(cached.model, cached.store)
		if store, ok := cached.store.(BatchJobStore); ok {
			batch.WithJobStore(store)
		}
	}
	return c
}

// WithMinPrompts makes Prefetch skip the batch job, leaving the prompts to run
// live, when fewer than n are given. A small set queues for as long as a big
// one and can outlive max_wait, while live calls answer at once.
func (c *PrefetchClient) WithMinPrompts(n int) *PrefetchClient {
	c.minPrompts = n
	return c
}

func newPrefetchClient(live Client, runner batchRunner, maxPrompts int, logger *slog.Logger) *PrefetchClient {
	return &PrefetchClient{
		live:         live,
		runner:       runner,
		maxPrompts:   maxPrompts,
		logger:       loggerOrDefault(logger),
		pending:      make(map[string]error),
		answers:      make(map[string]prefetchedAnswer),
		batchResults: make(map[uint64]struct{}),
		served:       make(map[uint64]struct{}),
	}
}

// WithCache shares decoded JSON results with the online cache across rounds and restarts.
func (c *PrefetchClient) WithCache(model string, store CacheStore) *PrefetchClient {
	c.model, c.store = model, store
	return c
}

func sameStore(a, b any) bool {
	if a == nil || b == nil {
		return false
	}
	x, y := reflect.ValueOf(a), reflect.ValueOf(b)
	return x.Kind() == reflect.Pointer && y.Kind() == reflect.Pointer && !x.IsNil() && !y.IsNil() && x.Type() == y.Type() && x.Pointer() == y.Pointer()
}

func (c *PrefetchClient) StructuredAssemblyKey(req Request, sourceStore CacheStore) (string, error) {
	if !req.Structured || !req.JSON || req.Schema == nil || req.AttemptToken != "" || req.Metadata.Stage != "assembly" || req.Metadata.SourceID == "" {
		return "", fmt.Errorf("structured assembly requires a schema and source identity")
	}
	batch, ok := c.runner.(*VertexBatch)
	if !ok || c.model == "" || batch.model != c.model || !sameStore(c.store, sourceStore) || !sameStore(batch.store, sourceStore) {
		return "", fmt.Errorf("structured assembly requires the same model and durable store for cache, jobs and source ownership")
	}
	if _, ok := c.store.(UncachedBatchJobClaimer); !ok {
		return "", fmt.Errorf("structured assembly requires atomic uncached job claims")
	}
	if _, ok := c.store.(BatchJobReconciler); !ok {
		return "", fmt.Errorf("structured assembly requires atomic job reconciliation")
	}
	return persistentRequestKey(c.model, req), nil
}

func (c *PrefetchClient) Prefetch(ctx context.Context, reqs []Request) {
	if len(reqs) == 0 {
		return
	}
	if ctx.Err() != nil {
		c.logger.Info("batch prefetch interrupted by shutdown; no requests submitted", "requests", len(reqs))
		return
	}
	// Persistent hits are removed before minimum/maximum batch-size decisions.
	missing := make([]Request, 0, len(reqs))
	seen := map[string]bool{}
	for _, r := range reqs {
		if ctx.Err() != nil {
			return
		}
		if r.Structured && r.Metadata.Stage != "assembly" {
			// Verdicts must not reuse generations across independent checks.
			continue
		}
		if r.Structured && (!r.JSON || r.Schema == nil || r.AttemptToken != "") {
			c.logger.Warn("invalid structured assembly batch request rejected")
			continue
		}
		key := requestKey(r.vertexRequest())
		if seen[key] {
			continue
		}
		seen[key] = true
		rctx := WithCallMetadata(ctx, r.Metadata)
		if r.Structured && c.store != nil {
			cacheKey := persistentRequestKey(c.model, r)
			value, found, err := c.store.GetLLMCache(cacheKey)
			if err != nil {
				c.mu.Lock()
				c.pending[key] = pendingRequests([]Request{r}, err)
				c.mu.Unlock()
				continue
			}
			if found {
				if jobs, ok := c.store.(BatchJobStore); ok {
					_, outstanding, jobErr := jobs.GetBatchJob(cacheKey)
					if jobErr != nil {
						c.mu.Lock()
						c.pending[key] = pendingRequests([]Request{r}, jobErr)
						c.mu.Unlock()
						continue
					}
					if outstanding {
						// Prove the remote job is terminal before releasing its guard.
						missing = append(missing, r)
						continue
					}
				}
				c.mu.Lock()
				c.answers[key] = prefetchedAnswer{text: value}
				c.mu.Unlock()
				continue
			}
		}
		if r.JSON && !r.Structured {
			if text, ok := readPersistent(rctx, c.store, c.logger, c.model, persistentRequestKey(c.model, r)); ok {
				c.mu.Lock()
				c.answers[key] = prefetchedAnswer{text: text}
				c.mu.Unlock()
				continue
			}
		}
		missing = append(missing, r)
	}
	if len(missing) == 0 {
		return
	}
	if c.maxPrompts > 0 && len(missing) > c.maxPrompts {
		c.logger.Warn("batch prefetch over max_prompts; the rest run live", "requests", len(missing), "max_prompts", c.maxPrompts)
		missing = missing[:c.maxPrompts]
	}
	start := time.Now()
	var answers map[string]string
	var err error
	structuredOnly := len(missing) > 0
	for _, request := range missing {
		structuredOnly = structuredOnly && request.Structured
	}
	// Durable source fences cannot wait forever for a minimum-sized group.
	// Small structured assembly groups still use one recoverable batch job.
	if len(missing) < c.minPrompts && !structuredOnly {
		c.logger.Info("batch prefetch skipped; too few prompts to batch, running live", "requests", len(missing), "min_prompts", c.minPrompts)
		if recoverer, ok := c.runner.(interface {
			recover(context.Context, []Request) (map[string]string, error)
		}); ok {
			answers, err = recoverer.recover(ctx, missing)
		} else {
			return
		}
	} else {
		answers, err = c.runner.run(ctx, missing)
	}
	c.mu.Lock()
	for key, text := range answers {
		c.nextBatchID++
		c.answers[key] = prefetchedAnswer{text: text, batchID: c.nextBatchID}
		c.batchResults[c.nextBatchID] = struct{}{}
		delete(c.pending, key)
	}
	var pending *PendingBatchError
	if errors.As(err, &pending) {
		for _, key := range pending.Keys {
			c.pending[key] = pending
		}
	}
	c.requested += len(missing)
	c.mu.Unlock()
	if err != nil {
		if pending != nil {
			var review *BatchReviewError
			if errors.As(err, &review) {
				c.logger.Error("batch requests require review; inference blocked", "reference", review.Reference, "reason", review.Reason, "requests", len(pending.Keys), "answered", len(answers))
			} else {
				c.logger.Info("batch requests remain pending; live duplication deferred", "requests", len(pending.Keys), "answered", len(answers))
			}
			return
		}
		if ctx.Err() != nil {
			c.logger.Info("batch prefetch interrupted by shutdown; prompts run live", "requests", len(missing))
			return
		}
		c.logger.Warn("batch prefetch failed; prompts run live", "requests", len(missing), "duration", time.Since(start).Round(time.Second), "error_kind", errorKind(err))
		return
	}
	c.logger.Info("batch prefetch finished", "requests", len(missing), "answered", len(answers), "duration", time.Since(start).Round(time.Second))
}

// answer returns a prefetched or persistently cached text for req.
func (c *PrefetchClient) answer(req Request) (prefetchedAnswer, bool) {
	key := requestKey(req.vertexRequest())
	c.mu.Lock()
	defer c.mu.Unlock()
	text, ok := c.answers[key]
	return text, ok
}

func (c *PrefetchClient) markServed(answer prefetchedAnswer) {
	if answer.batchID == 0 {
		return
	}
	c.mu.Lock()
	if _, ok := c.batchResults[answer.batchID]; ok {
		c.served[answer.batchID] = struct{}{}
	}
	c.mu.Unlock()
}

func (c *PrefetchClient) Cached(req Request, out any) bool {
	if req.Structured && (req.Metadata.Stage != "assembly" || req.Schema == nil || req.AttemptToken != "") {
		return false
	}
	decode := decodeInto
	if req.Structured {
		decode = func(text string, target any) error {
			return fillFresh(target, func(fresh any) error { return DecodeStructured(text, fresh) })
		}
	}
	answer, ok := c.answer(req)
	if !ok && req.JSON {
		text, ok := readPersistent(WithCallMetadata(context.Background(), req.Metadata), c.store, c.logger, c.model, persistentRequestKey(c.model, req))
		if ok && decode(text, out) == nil {
			c.mu.Lock()
			c.answers[requestKey(req.vertexRequest())] = prefetchedAnswer{text: text}
			c.mu.Unlock()
			return true
		}
		return false
	}
	if !ok {
		return false
	}
	if err := decode(answer.text, out); err != nil {
		if req.Structured {
			_ = c.holdInvalidStructured(req, err)
			c.logger.Error("invalid structured batch result held for review", "source_id", req.Metadata.SourceID, "stage", req.Metadata.Stage)
		}
		return false
	}
	c.markServed(answer)
	c.persistDecoded(context.Background(), req, out, !req.Structured || answer.batchID != 0)
	return true
}

// CachedJSON delegates to the durable cache without scheduling paid work.
func (c *PrefetchClient) CachedJSON(ctx context.Context, prompt, system string, out any) bool {
	reader, ok := c.live.(JSONCacheReader)
	return ok && reader.CachedJSON(ctx, prompt, system, out)
}

// CachedStructured passes a cache-only assembly lookup through the wrapper.
func (c *PrefetchClient) CachedStructured(ctx context.Context, prompt, system string, schema *Schema, out any) (bool, error) {
	reader, ok := c.live.(StructuredCacheReader)
	if !ok {
		if c.store == nil {
			return false, nil
		}
		return false, fmt.Errorf("structured assembly cache reader unavailable")
	}
	return reader.CachedStructured(ctx, prompt, system, schema, out)
}

func (c *PrefetchClient) Generate(ctx context.Context, prompt, system string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := c.pendingError(Request{Prompt: prompt, System: system}); err != nil {
		return "", err
	}
	if answer, ok := c.answer(Request{Prompt: prompt, System: system}); ok {
		c.markServed(answer)
		return answer.text, nil
	}
	return c.live.Generate(ctx, prompt, system)
}

func (c *PrefetchClient) GenerateJSON(ctx context.Context, prompt, system string, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	req := Request{Prompt: prompt, System: system, JSON: true, Schema: jsonResponseSchema(out)}
	unusableCompletedAnswer := false
	if answer, ok := c.answer(req); ok {
		err := decodeInto(answer.text, out)
		if err == nil {
			c.markServed(answer)
			c.persistDecoded(ctx, req, out, true)
			return nil
		}
		// A malformed batch answer must not cost the item; ask the live model.
		c.logger.Warn("prefetched answer unusable; asking the live model", "error_kind", "decode")
		c.mu.Lock()
		delete(c.answers, requestKey(req.vertexRequest()))
		c.mu.Unlock()
		// Retain the completed association until a valid replacement is durable.
		// Deleting it now would let another pod buy a new batch while this retry runs.
		unusableCompletedAnswer = true
	}
	if !unusableCompletedAnswer {
		if err := c.pendingError(req); err != nil {
			return err
		}
	}
	if err := fillFresh(out, func(fresh any) error { return c.live.GenerateJSON(ctx, prompt, system, fresh) }); err != nil {
		return err
	}
	c.persistDecoded(ctx, req, out, true)
	return nil
}

func (c *PrefetchClient) GenerateStructured(ctx context.Context, prompt, system string, schema *Schema, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if callMetadata(ctx).Stage != "assembly" || schema == nil {
		return c.live.GenerateStructured(ctx, prompt, system, schema, out)
	}
	req := Request{Prompt: prompt, System: system, JSON: true, Structured: true, Schema: schema, Metadata: callMetadata(ctx)}
	if answer, ok := c.answer(req); ok {
		if err := fillFresh(out, func(fresh any) error { return DecodeStructured(answer.text, fresh) }); err != nil {
			// The paid result must be inspected; don't silently purchase another.
			return c.holdInvalidStructured(req, err)
		}
		c.markServed(answer)
		c.persistDecoded(ctx, req, out, answer.batchID != 0)
		return nil
	}
	if err := c.pendingError(req); err != nil {
		return err
	}
	return c.live.GenerateStructured(ctx, prompt, system, schema, out)
}

func (c *PrefetchClient) holdInvalidStructured(req Request, cause error) error {
	if jobs, ok := c.store.(BatchJobStore); ok {
		key := persistentRequestKey(c.model, req)
		ref, exists, err := jobs.GetBatchJob(key)
		if err != nil {
			return pendingRequests([]Request{req}, err)
		}
		if exists && BatchJobReferenceState(ref) == "remote" {
			review := batchReviewPrefix + ref
			if err := swapBatchReference(jobs, []string{key}, ref, review); err != nil {
				return pendingRequests([]Request{req}, err)
			}
			return reviewRequests([]Request{req}, review, "invalid_structured_result")
		}
		if exists {
			return reviewRequests([]Request{req}, ref, "invalid_structured_result")
		}
	}
	return fmt.Errorf("invalid structured batch assembly: %w", cause)
}

// Release drops the cache and reports batch results consumed during this round.
// Results may be recovered from older jobs or remain in durable cache for later.
func (c *PrefetchClient) Release() {
	c.mu.Lock()
	requested, answered, served := c.requested, len(c.batchResults), 0
	for id := range c.batchResults {
		if _, ok := c.served[id]; ok {
			served++
		}
	}
	c.pending = make(map[string]error)
	c.answers = make(map[string]prefetchedAnswer)
	c.batchResults = make(map[uint64]struct{})
	c.served = make(map[uint64]struct{})
	c.requested = 0
	c.mu.Unlock()

	if requested > 0 {
		c.logger.Info("batch prefetch released", "lookups", requested, "batch_results", answered, "batch_results_used", served, "batch_results_unused_in_round", answered-served)
	}
}

// decodeInto decodes a JSON answer into out the way a live GenerateJSON call
// does, but only touches out when the answer decodes, so a failed attempt
// leaves nothing behind for the live retry to inherit.
func decodeInto(text string, out any) error {
	return fillFresh(out, func(fresh any) error { return unmarshalJSON(text, fresh) })
}
func fillFresh(out any, fill func(any) error) error {
	v := reflect.ValueOf(out)
	if !v.IsValid() || v.Kind() != reflect.Pointer || v.IsNil() {
		return fmt.Errorf("model response target must be a non-nil pointer")
	}
	fresh := reflect.New(v.Elem().Type())
	if err := fill(fresh.Interface()); err != nil {
		return err
	}
	if validator, ok := fresh.Interface().(ValidatedResponse); ok {
		if err := validator.ValidateLLMResponse(); err != nil {
			return fmt.Errorf("invalid model response: %w", err)
		}
	}
	v.Elem().Set(fresh.Elem())
	return nil
}
func (c *PrefetchClient) pendingError(req Request) error {
	c.mu.Lock()
	pending := c.pending[requestKey(req.vertexRequest())]
	c.mu.Unlock()
	if pending != nil {
		return pending
	}
	// Cover requests omitted by max_prompts or callers that did not prefetch.
	if jobs, ok := c.store.(BatchJobStore); ok {
		ref, exists, err := jobs.GetBatchJob(persistentRequestKey(c.model, req))
		if exists {
			state := BatchJobReferenceState(ref)
			if state == "review_required" || state == "abandoned" {
				return reviewRequests([]Request{req}, ref, state)
			}
		}
		if exists || err != nil {
			return pendingRequests([]Request{req}, err)
		}
	}
	return nil
}
func (c *PrefetchClient) persistDecoded(ctx context.Context, req Request, out any, settleJob bool) {
	ctx = WithCallMetadata(ctx, req.Metadata)
	if !req.JSON || c.store == nil {
		return
	}
	if req.Schema == nil {
		req.Schema = jsonResponseSchema(out)
	}
	key := persistentRequestKey(c.model, req)
	if encoded, err := json.Marshal(out); err == nil && writePersistent(ctx, c.store, c.logger, c.model, key, string(encoded)) && settleJob {
		if jobs, ok := c.store.(BatchJobStore); ok {
			ref, exists, err := jobs.GetBatchJob(key)
			if err != nil {
				cacheLog(ctx, c.logger, c.model, key, "job_cleanup_error")
				return
			}
			if !exists || BatchJobReferenceState(ref) != "remote" {
				return
			}
			if err := updateOwnedBatchReference(jobs, []string{key}, ref, ""); err != nil {
				cacheLog(ctx, c.logger, c.model, key, "job_cleanup_error")
			}
		}
	}
}
