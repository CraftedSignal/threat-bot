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

	"github.com/craftedsignal/threat-bot/internal/paidadmission"
)

// Request is one model call as a caller makes it: what Generate is given, or
// what GenerateJSON is given when JSON is set.
type Request struct {
	Prompt string
	System string
	JSON   bool
	// Schema identifies the expected decoded JSON shape in the persistent cache.
	// GenerateJSON keeps its existing wire format; schema-constrained generation uses GenerateStructured.
	Schema   *Schema
	Metadata CallMetadata
	// Structured preserves the constrained wire request. Schema alone continues
	// to describe only the expected cache type of legacy JSON requests.
	Structured bool
	// Scope is a durable pipeline stage/attempt identity, separate from prompt text.
	Scope string
	// Thinking is the thinking level of a structured request; empty leaves the
	// model its default.
	Thinking string `json:",omitempty"`
}

type deepThinkingContextKey struct{}

// WithDeepThinking lets the model think longer about the structured requests of
// ctx than it does by default. Gemini models take it from version 3 on.
func WithDeepThinking(ctx context.Context) context.Context {
	return context.WithValue(ctx, deepThinkingContextKey{}, "HIGH")
}

// structuredRequest is a schema-constrained request with what ctx says about it.
func structuredRequest(ctx context.Context, prompt, system string, schema *Schema) Request {
	scope, _ := ctx.Value(batchScopeContextKey{}).(string)
	thinking, _ := ctx.Value(deepThinkingContextKey{}).(string)
	return Request{Prompt: prompt, System: system, JSON: true, Structured: true, Schema: schema, Scope: scope, Thinking: thinking, Metadata: callMetadata(ctx)}
}

func (r Request) vertexRequest() vertexRequest {
	if r.Structured {
		req := newStructuredVertexRequest(r.Prompt, r.System, r.Schema)
		if r.Thinking != "" {
			req.GenerationConfig.ThinkingConfig = &vertexThinkingConfig{ThinkingLevel: r.Thinking}
		}
		return req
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
	if req.GenerationConfig != nil && req.GenerationConfig.ThinkingConfig != nil {
		field("thinking " + req.GenerationConfig.ThinkingConfig.ThinkingLevel)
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
	admission  *paidadmission.Gate
	pending    map[string]error

	mu           sync.Mutex
	reviewHolds  map[string]struct{} // review references already reported as an error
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
		reviewHolds:  make(map[string]struct{}),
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

func (c *PrefetchClient) Prefetch(ctx context.Context, reqs []Request) {
	c.prefetch(ctx, reqs, false)
}

func (c *PrefetchClient) prefetch(ctx context.Context, reqs []Request, recoverOnly bool) {
	recoverOnly = recoverOnly || checkGate(c.admission) != nil
	// Structured artifacts have an envelope and scoped identity; they must never
	// pass through the legacy JSON cache/answer decoding path.
	var ordinary, structured []Request
	for _, req := range reqs {
		if !req.Structured {
			ordinary = append(ordinary, req)
			continue
		}
		if !c.structuredBatchCapable(req) || (!recoverOnly && !c.structuredBatchEligible(req)) {
			continue
		}
		if recoverOnly {
			_, exists, err := c.store.(BatchJobStore).GetBatchJob(persistentRequestKey(c.model, req))
			if err != nil || !exists {
				continue
			}
		}
		structured = append(structured, req)
	}
	for start := 0; start < len(structured) && ctx.Err() == nil; start += MaxBatchRequests {
		c.runStructuredBatch(ctx, structured[start:min(start+MaxBatchRequests, len(structured))], !recoverOnly)
	}
	reqs = ordinary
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
		key := requestKey(r.vertexRequest())
		if seen[key] {
			continue
		}
		seen[key] = true
		rctx := WithCallMetadata(ctx, r.Metadata)
		if r.JSON {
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
	if !recoverOnly && c.maxPrompts > 0 && len(missing) > c.maxPrompts {
		c.logger.Warn("batch prefetch over max_prompts; the rest run live", "requests", len(missing), "max_prompts", c.maxPrompts)
		missing = missing[:c.maxPrompts]
	}
	start := time.Now()
	var answers map[string]string
	var err error
	if recoverOnly || len(missing) < c.minPrompts {
		if !recoverOnly {
			c.logger.Info("batch prefetch skipped; too few prompts to batch, running live", "requests", len(missing), "min_prompts", c.minPrompts)
		}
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
			reviews := batchReviews(err)
			held := 0
			for _, review := range reviews {
				requests := 0
				if review.Pending != nil {
					requests = len(review.Pending.Keys)
				}
				held += requests
				c.reportReviewHold(review, requests, len(answers))
			}
			if waiting := len(pending.Keys) - held; waiting > 0 || len(reviews) == 0 {
				c.logger.Info("batch requests remain pending; live duplication deferred", "requests", max(waiting, 0), "answered", len(answers))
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

// reportReviewHold logs the requests blocked by one review hold. The hold is
// durable and the service revisits its item every few minutes, so the error is
// logged once per hold and process: repeated on every visit it kept an alert
// open that no operator action could close. Work an operator abandoned is
// their recorded decision, not an error.
func (c *PrefetchClient) reportReviewHold(review *BatchReviewError, requests, answered int) {
	level, msg := slog.LevelError, "batch requests require review; inference blocked"
	c.mu.Lock()
	_, reported := c.reviewHolds[review.Reference]
	c.reviewHolds[review.Reference] = struct{}{}
	c.mu.Unlock()
	switch {
	case BatchJobReferenceState(review.Reference) == "abandoned":
		level, msg = slog.LevelInfo, "batch requests were abandoned by an operator; inference blocked"
	case reported:
		level, msg = slog.LevelInfo, "batch requests remain held for review; inference blocked"
	}
	c.logger.Log(context.Background(), level, msg, "reference", review.Reference, "reason", review.Reason, "requests", requests, "answered", answered)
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
	if req.Structured {
		hit, err := c.cachedStructuredRequest(context.Background(), req, out)
		return hit && err == nil
	}
	answer, ok := c.answer(req)
	if !ok && req.JSON {
		text, ok := readPersistent(WithCallMetadata(context.Background(), req.Metadata), c.store, c.logger, c.model, persistentRequestKey(c.model, req))
		if ok && decodeInto(text, out) == nil {
			c.mu.Lock()
			c.answers[requestKey(req.vertexRequest())] = prefetchedAnswer{text: text}
			c.mu.Unlock()
			return true
		}
		return false
	}
	if !ok || decodeInto(answer.text, out) != nil {
		if ok && answer.batchID != 0 {
			// An explicitly approved replacement has a one-attempt budget.
			// Preserve its visible review even when readiness rejects it before
			// GenerateJSON is reached. Ordinary batch fallback is unchanged.
			_ = c.pendingError(req, true)
		}
		return false
	}
	c.markServed(answer)
	c.persistDecoded(context.Background(), req, out)
	return true
}

// CachedJSON delegates to the durable cache without scheduling paid work.
func (c *PrefetchClient) CachedJSON(ctx context.Context, prompt, system string, out any) bool {
	reader, ok := c.live.(JSONCacheReader)
	return ok && reader.CachedJSON(ctx, prompt, system, out)
}

// LookupCachedJSON checks batch answers and outstanding work before the durable
// cache. It does not consume, persist, submit, or settle a batch result.
func (c *PrefetchClient) LookupCachedJSON(ctx context.Context, prompt, system string, out any) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	target := reflect.ValueOf(out)
	if !target.IsValid() || target.Kind() != reflect.Pointer || target.IsNil() {
		return false, fmt.Errorf("model response target must be a non-nil pointer")
	}
	req := Request{Prompt: prompt, System: system, JSON: true, Schema: jsonResponseSchema(out)}
	if answer, ok := c.answer(req); ok {
		var decoded any
		if err := unmarshalJSON(answer.text, &decoded); err != nil || decoded == nil {
			return false, ErrJSONCacheInvalid
		}
		fresh := reflect.New(target.Elem().Type())
		if err := decodeInto(answer.text, fresh.Interface()); err != nil {
			return false, ErrJSONCacheInvalid
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		target.Elem().Set(fresh.Elem())
		return true, nil
	}
	err := c.pendingError(req, false)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if err != nil {
		return false, err
	}
	reader, ok := c.live.(JSONCacheLookup)
	if !ok {
		return false, ErrJSONCacheUnsupported
	}
	return reader.LookupCachedJSON(ctx, prompt, system, out)
}

// CachedStructured reads a scoped batch artifact or delegates an assembly lookup.
func (c *PrefetchClient) CachedStructured(ctx context.Context, prompt, system string, schema *Schema, out any) (bool, error) {
	req := structuredRequest(ctx, prompt, system, schema)
	if c.structuredBatchCapable(req) {
		return c.cachedStructuredRequest(ctx, req, out)
	}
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
	if err := c.pendingError(Request{Prompt: prompt, System: system}, false); err != nil {
		return "", err
	}
	if answer, ok := c.answer(Request{Prompt: prompt, System: system}); ok {
		c.markServed(answer)
		return answer.text, nil
	}
	if err := checkGate(c.admission); err != nil {
		return "", err
	}
	return c.live.Generate(withPaidAdmission(ctx, c.admission), prompt, system)
}

func (c *PrefetchClient) GenerateJSON(ctx context.Context, prompt, system string, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	req := Request{Prompt: prompt, System: system, JSON: true, Schema: jsonResponseSchema(out)}
	c.collectUnclaimed(ctx, req)
	unusableCompletedAnswer := false
	if answer, ok := c.answer(req); ok {
		err := decodeInto(answer.text, out)
		if err == nil {
			c.markServed(answer)
			c.persistDecoded(ctx, req, out)
			return nil
		}
		c.logger.Warn("prefetched answer unusable", "error_kind", "decode")
		c.mu.Lock()
		delete(c.answers, requestKey(req.vertexRequest()))
		c.mu.Unlock()
		// Retain the completed association until a valid replacement is durable.
		// Deleting it now would let another pod buy a new batch while this retry runs.
		// An invalid persisted artifact does not prove that the associated paid
		// job completed. Only an answer returned by this batch run does.
		unusableCompletedAnswer = answer.batchID != 0
	}
	if err := c.pendingError(req, unusableCompletedAnswer); err != nil {
		return err
	}
	if err := checkGate(c.admission); err != nil {
		if c.CachedJSON(ctx, prompt, system, out) {
			return nil
		}
		return err
	}
	if err := fillFresh(out, func(fresh any) error {
		return c.live.GenerateJSON(withPaidAdmission(ctx, c.admission), prompt, system, fresh)
	}); err != nil {
		return err
	}
	c.persistDecoded(ctx, req, out)
	return nil
}

// collectUnclaimed looks at the job of a request that no Prefetch of this round
// asked for: its answer was bought for a step that the item did not take in the
// end. A round plans requests for new items only, so the caller would be told to
// wait for a job that nobody reads. It never buys anything, and a job that an
// operator has to look at is left to the hold it is under.
func (c *PrefetchClient) collectUnclaimed(ctx context.Context, req Request) {
	jobs, ok := c.store.(BatchJobStore)
	if !ok {
		return
	}
	key := requestKey(req.vertexRequest())
	c.mu.Lock()
	_, answered := c.answers[key]
	_, waiting := c.pending[key]
	c.mu.Unlock()
	if answered || waiting {
		return
	}
	ref, exists, err := readBatchJob(jobs, persistentRequestKey(c.model, req))
	if err != nil || !exists {
		return
	}
	if state := BatchJobReferenceState(ref); state != "remote" && state != "creating" {
		return
	}
	req.Metadata = callMetadata(ctx)
	c.prefetch(ctx, []Request{req}, true)
}

// GenerateStructured suspends eligible scoped calls for a collection session;
// other structured calls retain their existing online/cache behavior.
func (c *PrefetchClient) GenerateStructured(ctx context.Context, prompt, system string, schema *Schema, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if handled, err := c.generateStructuredBatch(ctx, prompt, system, schema, out, structuredBatchNormal); handled {
		return err
	}
	if err := checkGate(c.admission); err != nil {
		if hit, cacheErr := c.CachedStructured(ctx, prompt, system, schema, out); cacheErr != nil {
			return cacheErr
		} else if hit {
			return nil
		}
		return err
	}
	return c.live.GenerateStructured(withPaidAdmission(ctx, c.admission), prompt, system, schema, out)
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
func (c *PrefetchClient) pendingError(req Request, completedAnswer bool) error {
	c.mu.Lock()
	pending := c.pending[requestKey(req.vertexRequest())]
	c.mu.Unlock()
	// Cover requests omitted by max_prompts or callers that did not prefetch.
	if jobs, ok := c.store.(BatchJobStore); ok {
		ref, exists, err := readBatchJob(jobs, persistentRequestKey(c.model, req))
		if err != nil {
			c.logger.Warn("batch state lookup failed; inference blocked", "error_kind", errorKind(err))
			return pendingRequests([]Request{req}, errors.Join(err, pending))
		}
		if exists {
			state := BatchJobReferenceState(ref)
			if state == "review_required" || state == "abandoned" {
				return reviewRequests([]Request{req}, ref, state)
			}
			// Completed malformed batch output may fall back live only after a
			// successful lookup excludes any review or unknown-creation hold.
			if completedAnswer && pending == nil && state == "remote" && ValidateBatchJobResourceName(ref) == nil {
				if audited, ok := c.store.(interface{ BatchRetryApproved(string) (bool, error) }); ok {
					approved, err := audited.BatchRetryApproved(persistentRequestKey(c.model, req))
					if err != nil {
						return pendingRequests([]Request{req}, err)
					}
					if approved {
						hold := "review:approved_retry_invalid_output:" + ref
						if err := swapBatchReference(jobs, []string{persistentRequestKey(c.model, req)}, ref, hold); err != nil {
							return pendingRequests([]Request{req}, err)
						}
						return reviewRequests([]Request{req}, hold, "approved_retry_invalid_output")
					}
				}
				return nil
			}
		}
		// A durable review can supersede an earlier in-memory pending result.
		// Otherwise preserve that result's original cause.
		if pending != nil {
			return pending
		}
		if exists {
			return pendingRequests([]Request{req}, nil)
		}
	}
	return pending
}
func (c *PrefetchClient) persistDecoded(ctx context.Context, req Request, out any) {
	ctx = WithCallMetadata(ctx, req.Metadata)
	if !req.JSON || c.store == nil {
		return
	}
	if req.Schema == nil {
		req.Schema = jsonResponseSchema(out)
	}
	key := persistentRequestKey(c.model, req)
	if encoded, err := json.Marshal(out); err == nil && writePersistent(ctx, c.store, c.logger, c.model, key, string(encoded)) {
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
