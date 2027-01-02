package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/craftedsignal/threat-bot/internal/paidadmission"
)

type structuredBatchContextKey struct{}
type batchScopeContextKey struct{}

// StructuredBatch collects currently eligible dependent calls before submitting
// a group. The pipeline owns stage order, durable attempt scopes and eligibility.
type StructuredBatch struct {
	mu     sync.Mutex
	groups []structuredBatchGroup
}
type structuredBatchGroup struct {
	client   *PrefetchClient
	requests []Request
	keys     map[string]bool
}

func WithStructuredBatch(ctx context.Context) (context.Context, *StructuredBatch) {
	session := &StructuredBatch{}
	return context.WithValue(ctx, structuredBatchContextKey{}, session), session
}
func StructuredBatchActive(ctx context.Context) bool {
	session, _ := ctx.Value(structuredBatchContextKey{}).(*StructuredBatch)
	return session != nil
}

// WithBatchScope appends a stable pipeline identity without changing model text.
func WithBatchScope(ctx context.Context, scope string) context.Context {
	old, _ := ctx.Value(batchScopeContextKey{}).(string)
	if scope == "" {
		return ctx
	}
	if old != "" {
		scope = old + "/" + scope
	}
	return context.WithValue(ctx, batchScopeContextKey{}, scope)
}

func (s *StructuredBatch) add(c *PrefetchClient, req Request) {
	// Callers may reuse a schema object; the collected wire shape is immutable.
	raw, _ := json.Marshal(req.Schema)
	var schema Schema
	_ = json.Unmarshal(raw, &schema)
	req.Schema = &schema
	key := persistentRequestKey(c.model, req)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.groups {
		g := &s.groups[i]
		if g.client != c {
			continue
		}
		if !g.keys[key] {
			g.requests = append(g.requests, req)
			g.keys[key] = true
		}
		return
	}
	s.groups = append(s.groups, structuredBatchGroup{client: c, requests: []Request{req}, keys: map[string]bool{key: true}})
}

// Flush rechecks current eligibility and admission immediately before grouped
// submission. It reports whether a completed response or terminal artifact is
// now available for replay. Pending jobs alone are not progress. Rejected keys
// retain their existing paid associations; an empty collection does no work.
func (s *StructuredBatch) Flush(ctx context.Context, eligible func(Request) bool) bool {
	if s == nil || ctx.Err() != nil {
		return false
	}
	s.mu.Lock()
	groups := s.groups
	s.groups = nil
	s.mu.Unlock()
	processed := false
	for _, g := range groups {
		var reqs []Request
		for _, req := range g.requests {
			if ctx.Err() != nil {
				return processed
			}
			if eligible != nil && !eligible(req) {
				continue
			}
			if !g.client.structuredBatchEligible(req) {
				continue
			}
			if _, hit, err := g.client.readStructuredArtifact(ctx, req); err != nil || hit {
				processed = processed || hit
				continue
			}
			// A gate closing after collection permits only recovery of existing jobs.
			if g.client.structuredAdmission(ctx) != nil {
				jobs := g.client.store.(BatchJobStore)
				_, exists, err := jobs.GetBatchJob(persistentRequestKey(g.client.model, req))
				if err != nil || !exists {
					continue
				}
			}
			reqs = append(reqs, req)
		}
		for start := 0; start < len(reqs); start += MaxBatchRequests {
			if ctx.Err() != nil {
				return processed
			}
			ready := g.client.runStructuredBatch(ctx, reqs[start:min(start+MaxBatchRequests, len(reqs))], g.client.structuredAdmission(ctx) == nil)
			processed = processed || ready
		}
	}
	return processed
}

func structuredBatchStage(stage string) bool {
	switch stage {
	case "assembly", "rules", "rule_repair", "grounding", "grounding_recheck", "claim_evidence_grounding", "merge_delta_grounding", "grounding_repair", "grounding_evidence_repair", GroundingReviewStage:
		return true
	}
	return false
}

// Cloud Storage batch input is imported through a transport with a 15 nested
// record limit. Count actual JSON objects, including the JSONL request envelope;
// repeated records have the same depth as scalar records.
func structuredBatchDepth(req Request) int {
	raw, err := json.Marshal(struct {
		Request vertexRequest `json:"request"`
	}{req.vertexRequest()})
	if err != nil {
		return 16
	}
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return 16
	}
	var depth func(any) int
	depth = func(value any) int {
		maxDepth := 0
		switch v := value.(type) {
		case map[string]any:
			for _, child := range v {
				maxDepth = max(maxDepth, depth(child))
			}
			return maxDepth + 1
		case []any:
			for _, child := range v {
				maxDepth = max(maxDepth, depth(child))
			}
		}
		return maxDepth
	}
	return depth(value)
}

func (c *PrefetchClient) structuredAdmission(ctx context.Context) error {
	if err := checkPaidAdmission(ctx); err != nil {
		return err
	}
	return checkGate(c.admission)
}
func (c *PrefetchClient) structuredBatchCapable(req Request) bool {
	runner, ok := c.runner.(*VertexBatch)
	if !ok || runner.store == nil || c.store == nil || c.model == "" || c.model != runner.model || req.Scope == "" || req.Schema == nil || !structuredBatchStage(req.Metadata.Stage) {
		return false
	}
	if _, ok := c.store.(BatchJobStore); !ok {
		return false
	}
	return structuredBatchDepth(req) <= 15
}

func (c *PrefetchClient) structuredBatchEligible(req Request) bool {
	if !c.structuredBatchCapable(req) {
		return false
	}
	_, atomicCache := c.store.(CacheInsertStore)
	_, atomicJobs := c.runner.(*VertexBatch).store.(BatchJobClaimer)
	return atomicCache && atomicJobs
}

// ErrRequestNeverSent is the cause of a PendingBatchError for a retained request
// that has neither a saved copy nor a job. Sending saves the request and claims
// its key before it calls the provider, so nothing was bought and no answer can
// arrive. A saved copy without a job is not reported as such: its outcome is
// unknown.
var ErrRequestNeverSent = errors.New("batch request was never sent")

type structuredBatchMode uint8

const (
	structuredBatchNormal structuredBatchMode = iota
	structuredBatchRetained
	structuredBatchDependent
)

// GroundingSequenceParentStage relates a request to its grounding checkpoint.
// Evidence correction, brief correction and the second opinion retain the
// parent's exact scope while their literal metadata stage identifies the child. Source and full scope ownership are
// still checked by the caller; this function never changes request metadata.
func GroundingSequenceParentStage(req Request) (string, bool) {
	switch req.Metadata.Stage {
	case "grounding":
		if strings.HasSuffix(req.Scope, "/initial") {
			return "grounding", true
		}
	case "grounding_recheck":
		if strings.HasSuffix(req.Scope, "/recheck") {
			return "grounding_recheck", true
		}
	case "grounding_repair", "grounding_evidence_repair", GroundingReviewStage:
		if strings.HasSuffix(req.Scope, "/initial") {
			return "grounding", true
		}
		if strings.HasSuffix(req.Scope, "/recheck") {
			return "grounding_recheck", true
		}
	}
	return "", false
}

// RecoverGroundingSequence first consumes an exact retained initial/recheck
// result. Only then may its one evidence child use normal atomic batch creation.
// The wrapper belongs to one Check invocation; nothing may fall back online.
func RecoverGroundingSequence(client Client) Client { return &retainedGroundingClient{inner: client} }

type retainedGroundingClient struct {
	inner                  Client
	mu                     sync.Mutex
	proved                 bool
	initialKey, childKey   string
	model, sourceID, scope string
}

func (c *retainedGroundingClient) Generate(context.Context, string, string) (string, error) {
	return "", &PendingBatchError{}
}
func (c *retainedGroundingClient) GenerateJSON(context.Context, string, string, any) error {
	return &PendingBatchError{}
}
func (c *retainedGroundingClient) GenerateStructured(ctx context.Context, prompt, system string, schema *Schema, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	client, ok := c.inner.(*PrefetchClient)
	if !ok {
		return &PendingBatchError{}
	}
	metadata := callMetadata(ctx)
	req := structuredRequest(ctx, prompt, system, schema)
	scope := req.Scope
	key := persistentRequestKey(client.model, req)
	if metadata.SourceID == "" || scope == "" {
		return pendingRequests([]Request{req}, nil)
	}
	_, validSequence := GroundingSequenceParentStage(req)
	switch metadata.Stage {
	case "grounding", "grounding_recheck":
		c.proved = false
		if !validSequence || (c.initialKey != "" && c.initialKey != key) {
			return pendingRequests([]Request{req}, nil)
		}
		handled, err := client.generateStructuredBatch(ctx, prompt, system, schema, out, structuredBatchRetained)
		if !handled {
			return pendingRequests([]Request{req}, err)
		}
		if err == nil {
			c.proved, c.initialKey = true, key
			c.model, c.sourceID, c.scope = client.model, metadata.SourceID, scope
		}
		return err
	case "grounding_evidence_repair":
		if !validSequence || !c.proved || c.model != client.model || c.sourceID != metadata.SourceID || c.scope != scope || (c.childKey != "" && c.childKey != key) {
			return pendingRequests([]Request{req}, nil)
		}
		c.childKey = key
		handled, err := client.generateStructuredBatch(ctx, prompt, system, schema, out, structuredBatchDependent)
		if !handled {
			return pendingRequests([]Request{req}, err)
		}
		return err
	default:
		return pendingRequests([]Request{req}, nil)
	}
}

func (c *PrefetchClient) generateStructuredBatch(ctx context.Context, prompt, system string, schema *Schema, out any, mode structuredBatchMode) (bool, error) {
	req := structuredRequest(ctx, prompt, system, schema)
	if !c.structuredBatchCapable(req) {
		if mode != structuredBatchNormal {
			return true, pendingRequests([]Request{req}, nil)
		}
		return false, nil
	}
	jobs := c.store.(BatchJobStore)
	ref, exists, err := readBatchJob(jobs, persistentRequestKey(c.model, req))
	if err != nil {
		return true, pendingRequests([]Request{req}, err)
	}
	if exists {
		state := BatchJobReferenceState(ref)
		if state == "review_required" || state == "abandoned" {
			return true, reviewRequests([]Request{req}, ref, state)
		}
	}
	artifact, hit, err := c.readStructuredArtifact(ctx, req)
	if err != nil {
		return true, pendingRequests([]Request{req}, err)
	} else if hit {
		return true, c.acceptStructuredArtifact(ctx, req, artifact, out)
	}
	session, _ := ctx.Value(structuredBatchContextKey{}).(*StructuredBatch)
	if mode == structuredBatchDependent && !exists && artifact.Request != nil {
		// A prior manifest without its association has an unproven outcome.
		// Typed initial consumption cannot authorize replacing that old child.
		return true, pendingRequests([]Request{req}, nil)
	}
	if mode == structuredBatchRetained || (mode == structuredBatchDependent && exists) {
		if !exists {
			var cause error
			if artifact.Request == nil {
				cause = ErrRequestNeverSent
			}
			return true, pendingRequests([]Request{req}, cause)
		}
		c.runStructuredBatch(ctx, []Request{req}, false)
	} else if admissionErr := c.structuredAdmission(ctx); admissionErr != nil {
		if !exists {
			return true, admissionErr
		}
		// Closed admission cannot enqueue fresh work. Existing associations may still
		// be harvested and accepted without another paid provider write.
		c.runStructuredBatch(ctx, []Request{req}, false)
	} else if session != nil && c.structuredBatchEligible(req) {
		session.add(c, req)
		return true, pendingRequests([]Request{req}, nil)
	} else if exists {
		c.runStructuredBatch(ctx, []Request{req}, false)
	} else if artifact.Request != nil {
		// A retained unsent manifest cannot silently change transport when a
		// fresh-creation capability is temporarily unavailable.
		return true, pendingRequests([]Request{req}, nil)
	} else {
		if mode != structuredBatchNormal {
			return true, pendingRequests([]Request{req}, nil)
		}
		return false, nil
	}
	if artifact, hit, err := c.readStructuredArtifact(ctx, req); err != nil {
		return true, pendingRequests([]Request{req}, err)
	} else if hit {
		return true, c.acceptStructuredArtifact(ctx, req, artifact, out)
	}
	ref, exists, err = readBatchJob(jobs, persistentRequestKey(c.model, req))
	if err == nil && exists {
		state := BatchJobReferenceState(ref)
		if state == "review_required" || state == "abandoned" {
			return true, reviewRequests([]Request{req}, ref, state)
		}
	}
	return true, pendingRequests([]Request{req}, err)
}

// A scoped artifact retains the exact terminal response, including finish and
// decode failures. It is not a globally reusable grounding verdict.
type structuredBatchArtifact struct {
	Version  int                     `json:"version"`
	Response *vertexResponse         `json:"response,omitempty"`
	Failure  *structuredBatchFailure `json:"failure,omitempty"`
	// An unsatisfied manifest is overwritten only by its terminal artifact. It
	// lets closed admission recover an existing association without processItem.
	Request    *Request `json:"request,omitempty"`
	Model      string   `json:"model,omitempty"`
	RequestKey string   `json:"request_key,omitempty"`
	SourceID   string   `json:"source_id,omitempty"`
}
type structuredBatchFailure struct {
	Kind       string `json:"kind"`
	Message    string `json:"message"`
	StatusCode int    `json:"status_code,omitempty"`
	Body       string `json:"body,omitempty"`
}

func (a structuredBatchArtifact) valid() bool {
	return a.Version == 1 && a.Request == nil && ((a.Response != nil && a.Failure == nil) || (a.Response == nil && a.Failure != nil && a.Failure.Kind != ""))
}

func (c *PrefetchClient) validStructuredManifest(a structuredBatchArtifact, key string) bool {
	return validStructuredManifest(a, key) && a.Model == c.model && c.structuredBatchCapable(*a.Request)
}

func validStructuredManifest(a structuredBatchArtifact, key string) bool {
	return a.Version == 1 && a.Response == nil && a.Failure == nil && a.Request != nil && a.SourceID == a.Request.Metadata.SourceID && a.Request.Structured && persistentRequestKey(a.Model, *a.Request) == key
}

// RetainedStructuredRequest reads only an exact, key-validated pending manifest.
// It performs no provider, cache mutation or request reconstruction operation.
func RetainedStructuredRequest(raw, key string) (Request, bool) {
	var a structuredBatchArtifact
	if json.Unmarshal([]byte(raw), &a) != nil || !validStructuredManifest(a, key) {
		return Request{}, false
	}
	return *a.Request, true
}

func (c *PrefetchClient) boundStructuredArtifact(a structuredBatchArtifact, key, sourceID string) bool {
	return a.valid() && a.Model == c.model && a.RequestKey == key && (sourceID == "" || a.SourceID == sourceID)
}
func (a structuredBatchArtifact) decode(out any) error {
	if !a.valid() {
		return fmt.Errorf("invalid structured batch artifact")
	}
	if f := a.Failure; f != nil {
		switch f.Kind {
		case "http":
			return &HTTPError{StatusCode: f.StatusCode, Body: f.Body}
		case "request":
			return &RequestError{Err: errors.New(f.Message)}
		case "output":
			return &OutputError{Err: errors.New(f.Message)}
		default:
			return errors.New(f.Message)
		}
	}
	text, err := structuredText(*a.Response)
	if err != nil {
		return err
	}
	return fillFresh(out, func(fresh any) error { return DecodeStructured(text, fresh) })
}
func (c *PrefetchClient) readStructuredArtifact(ctx context.Context, req Request) (structuredBatchArtifact, bool, error) {
	var artifact structuredBatchArtifact
	if err := ctx.Err(); err != nil {
		return artifact, false, err
	}
	raw, hit, err := c.store.GetLLMCache(persistentRequestKey(c.model, req))
	if err != nil || !hit {
		return artifact, hit, err
	}
	if json.Unmarshal([]byte(raw), &artifact) != nil {
		return artifact, false, fmt.Errorf("invalid saved structured batch artifact")
	}
	key := persistentRequestKey(c.model, req)
	if c.validStructuredManifest(artifact, key) && (req.Metadata.SourceID == "" || artifact.SourceID == req.Metadata.SourceID) {
		return artifact, false, nil
	}
	if !c.boundStructuredArtifact(artifact, key, req.Metadata.SourceID) {
		return artifact, false, fmt.Errorf("invalid saved structured batch artifact")
	}
	return artifact, true, nil
}
func (c *PrefetchClient) acceptStructuredArtifact(ctx context.Context, req Request, artifact structuredBatchArtifact, out any) error {
	if err := artifact.decode(out); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	key := persistentRequestKey(c.model, req)
	jobs := c.store.(BatchJobStore)
	ref, exists, err := readBatchJob(jobs, key)
	if err != nil {
		return pendingRequests([]Request{req}, err)
	}
	if exists && BatchJobReferenceState(ref) == "remote" {
		if err := updateOwnedBatchReference(jobs, []string{key}, ref, ""); err != nil {
			cacheLog(ctx, c.logger, c.model, key, "job_cleanup_error")
		}
	}
	return nil
}

func (c *PrefetchClient) cachedStructuredRequest(ctx context.Context, req Request, out any) (bool, error) {
	if !c.structuredBatchCapable(req) {
		return false, nil
	}
	ref, exists, err := c.store.(BatchJobStore).GetBatchJob(persistentRequestKey(c.model, req))
	if err != nil {
		return false, err
	}
	if exists && (BatchJobReferenceState(ref) == "review_required" || BatchJobReferenceState(ref) == "abandoned") {
		return false, reviewRequests([]Request{req}, ref, BatchJobReferenceState(ref))
	}
	artifact, hit, err := c.readStructuredArtifact(ctx, req)
	if err != nil || !hit {
		return false, err
	}
	err = c.acceptStructuredArtifact(ctx, req, artifact, out)
	return err == nil, err
}
func (c *PrefetchClient) runStructuredBatch(ctx context.Context, reqs []Request, allowCreate bool) bool {
	runner := c.runner.(*VertexBatch)
	ready := false
	// Answers are matched by echoed wire request. Different existing jobs (or a
	// new authorized attempt) may contain identical wire text, so never merge
	// their answer maps before binding an artifact to its logical request key.
	type group struct {
		reference string
		format    string
		requests  []Request
		wireKeys  map[string]bool
	}
	var groups []group
	groupIndex := map[string]int{}
	for _, req := range reqs {
		completed, send := c.retainStructuredManifest(ctx, req)
		ready = ready || completed
		if !send {
			continue
		}
		ref, exists, err := c.store.(BatchJobStore).GetBatchJob(persistentRequestKey(c.model, req))
		if err != nil {
			continue
		}
		if !exists {
			ref = ""
		}
		index, ok := groupIndex[ref]
		wireKey := requestKey(req.vertexRequest())
		format, _ := json.Marshal(req.Schema)
		if ref == "" {
			// Two authorized attempts can have identical prompts and schemas.
			// The provider echoes no logical scope, so their independent samples
			// must occupy different jobs rather than share an arbitrary first row.
			//
			// The provider also reads the input of a job as one table: each
			// request gets the answer fields of all the others. Those of a brief
			// made the format of the rules too large, and every request for rules
			// in such a job was refused. So a job holds one answer format.
			ok = false
			for i := range groups {
				if groups[i].reference == "" && groups[i].format == string(format) && !groups[i].wireKeys[wireKey] {
					index, ok = i, true
					break
				}
			}
		}
		if !ok {
			index = len(groups)
			groupIndex[ref] = index
			groups = append(groups, group{reference: ref, format: string(format), wireKeys: map[string]bool{}})
		}
		groups[index].requests = append(groups[index].requests, req)
		groups[index].wireKeys[wireKey] = true
	}
	for _, group := range groups {
		var answers map[string]string
		var err error
		callCtx := withBatchCallMetadata(ctx, group.requests)
		if group.reference != "" {
			answers, err = runner.resume(callCtx, group.reference, group.requests)
		} else if allowCreate && c.structuredAdmission(ctx) == nil {
			answers, err = runner.runNewChecked(callCtx, group.requests, func(checkCtx context.Context) error {
				// A different client may finish and release the old association
				// after we read it but before our atomic claim. The claim now
				// excludes other creates; recheck the actual artifact store while
				// owning it, before sending any paid provider request.
				for _, req := range group.requests {
					if _, hit, readErr := c.readStructuredArtifact(checkCtx, req); readErr != nil || hit {
						return pendingRequests(group.requests, readErr)
					}
				}
				return nil
			})
		} else {
			continue
		}
		ready = c.persistStructuredAnswers(ctx, group.requests, answers, err) || ready
		for _, req := range group.requests {
			_, hit, _ := c.readStructuredArtifact(ctx, req)
			ready = ready || hit
		}
	}
	return ready
}

func (c *PrefetchClient) persistStructuredAnswers(ctx context.Context, reqs []Request, answers map[string]string, err error) bool {
	var pending *PendingBatchError
	uncertain := errors.As(err, &pending) || errors.Is(err, paidadmission.ErrDeferred) || ctx.Err() != nil
	ready := false
	for _, req := range reqs {
		key := persistentRequestKey(c.model, req)
		raw, answered := answers[requestKey(req.vertexRequest())]
		if !answered && err != nil && !uncertain {
			failure := &structuredBatchFailure{Kind: "request", Message: err.Error()}
			var he *HTTPError
			if errors.As(err, &he) {
				failure = &structuredBatchFailure{Kind: "http", StatusCode: he.StatusCode, Body: he.Body, Message: he.Error()}
			}
			encoded, _ := json.Marshal(structuredBatchArtifact{Version: 1, Failure: failure})
			raw, answered = string(encoded), true
		}
		if !answered {
			continue
		}
		var artifact structuredBatchArtifact
		if json.Unmarshal([]byte(raw), &artifact) != nil || !artifact.valid() {
			continue
		}
		artifact.Model, artifact.RequestKey, artifact.SourceID = c.model, key, req.Metadata.SourceID
		encoded, _ := json.Marshal(artifact)
		raw = string(encoded)
		if err := c.store.PutLLMCache(key, raw); err != nil {
			cacheLog(ctx, c.logger, c.model, key, "write_error")
		} else {
			ready = true
		}
	}
	return ready
}

// retainStructuredManifest reserves the exact request locally before entering
// provider creation. A cache failure cannot turn into an untracked paid POST.
func (c *PrefetchClient) retainStructuredManifest(ctx context.Context, req Request) (completed, send bool) {
	if ctx.Err() != nil {
		return false, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key := persistentRequestKey(c.model, req)
	raw, exists, err := c.store.GetLLMCache(key)
	if err != nil {
		cacheLog(ctx, c.logger, c.model, key, "read_error")
		return false, false
	}
	if exists {
		var artifact structuredBatchArtifact
		if json.Unmarshal([]byte(raw), &artifact) != nil {
			return false, false
		}
		return c.boundStructuredArtifact(artifact, key, req.Metadata.SourceID), c.validStructuredManifest(artifact, key) && (req.Metadata.SourceID == "" || artifact.SourceID == req.Metadata.SourceID)
	}
	encoded, err := json.Marshal(structuredBatchArtifact{Version: 1, Request: &req, Model: c.model, SourceID: req.Metadata.SourceID})
	if err != nil {
		return false, false
	}
	store, atomic := c.store.(CacheInsertStore)
	if !atomic {
		return false, false
	}
	inserted, err := store.PutLLMCacheIfAbsent(key, string(encoded))
	if err != nil {
		cacheLog(ctx, c.logger, c.model, key, "write_error")
		return false, false
	}
	if inserted {
		return false, true
	}
	// An independent client won the reservation and may already have completed
	// and consumed its job. Never replace that winner with an older manifest.
	raw, exists, err = c.store.GetLLMCache(key)
	if err != nil || !exists {
		return false, false
	}
	var artifact structuredBatchArtifact
	if json.Unmarshal([]byte(raw), &artifact) != nil {
		return false, false
	}
	return c.boundStructuredArtifact(artifact, key, req.Metadata.SourceID), c.validStructuredManifest(artifact, key) && (req.Metadata.SourceID == "" || artifact.SourceID == req.Metadata.SourceID)
}

// RecoverStructuredRequests reads exact manifests for already-associated paid
// work. It never discovers fresh stages, queues work or submits a provider POST.
// Outputs remain associated until normal typed consumption validates them.
func (c *PrefetchClient) RecoverStructuredRequests(ctx context.Context, keys []string) {
	jobs, ok := c.store.(BatchJobStore)
	runner, batch := c.runner.(*VertexBatch)
	if !ok || !batch || runner.store == nil {
		return
	}
	var reqs []Request
	seen := map[string]bool{}
	for _, key := range keys {
		if ctx.Err() != nil {
			return
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		ref, exists, err := jobs.GetBatchJob(key)
		if err != nil || !exists || BatchJobReferenceState(ref) == "review_required" || BatchJobReferenceState(ref) == "abandoned" {
			continue
		}
		raw, exists, err := c.store.GetLLMCache(key)
		if err != nil || !exists {
			continue
		}
		var manifest structuredBatchArtifact
		if json.Unmarshal([]byte(raw), &manifest) != nil || !c.validStructuredManifest(manifest, key) {
			continue
		}
		reqs = append(reqs, *manifest.Request)
	}
	for start := 0; start < len(reqs); start += MaxBatchRequests {
		if ctx.Err() != nil {
			return
		}
		c.runStructuredBatch(ctx, reqs[start:min(start+MaxBatchRequests, len(reqs))], false)
	}
}
