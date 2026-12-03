package llm

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

func TestStructuredBatchRequestMatchesOnlineWireFormat(t *testing.T) {
	schema := MustSchemaOf[boundedScore]()
	batch := Request{Prompt: "article", System: "assemble", JSON: true, Structured: true, Schema: schema}
	got, err := json.Marshal(batch.vertexRequest())
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(newStructuredVertexRequest(batch.Prompt, batch.System, schema))
	if err != nil {
		t.Fatal(err)
	}
	var gotValue, wantValue any
	if err := json.Unmarshal(got, &gotValue); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(want, &wantValue); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotValue, wantValue) {
		t.Fatalf("batch request differs from online structured request: %s vs %s", got, want)
	}
	plain := Request{Prompt: batch.Prompt, System: batch.System, JSON: true, Schema: schema}
	if requestKey(batch.vertexRequest()) == requestKey(plain.vertexRequest()) {
		t.Fatal("structured and unconstrained JSON share a request identity")
	}
	if persistentRequestKey("model", batch) != structuredRequestKey("model", batch.Prompt, batch.System, schema) {
		t.Fatal("batch and online assembly cache identities differ")
	}
	if persistentRequestKey("model", batch) == persistentRequestKey("model", plain) {
		t.Fatal("structured and plain JSON share persistent identity")
	}
}

func TestStructuredAssemblyPrefetchPersistsAndReusesValidatedAnswer(t *testing.T) {
	store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{}}}
	live := &structuredCacheClient{response: `{"score":3}`}
	runner := &fakeRunner{answers: map[string]string{"p": `{"score":4}`}}
	schema := MustSchemaOf[boundedScore]()
	req := Request{Prompt: "p", System: "s", JSON: true, Structured: true, Schema: schema, Metadata: CallMetadata{Stage: "assembly"}}
	ctx := generationContext("assembly")
	first := newPrefetchClient(live, runner, 10, quietLogger()).WithCache("m", store)
	first.Prefetch(ctx, []Request{req})
	var result boundedScore
	if err := first.GenerateStructured(ctx, "p", "s", schema, &result); err != nil || result.Score != 4 || live.calls != 0 {
		t.Fatalf("batch answer not used: result=%+v calls=%d err=%v", result, live.calls, err)
	}
	first.Release()
	second := newPrefetchClient(live, runner, 10, quietLogger()).WithCache("m", store)
	second.Prefetch(ctx, []Request{req})
	result = boundedScore{}
	if err := second.GenerateStructured(ctx, "p", "s", schema, &result); err != nil || result.Score != 4 || live.calls != 0 || len(runner.got) != 1 {
		t.Fatalf("restart bought identical request: result=%+v live=%d batches=%d err=%v", result, live.calls, len(runner.got), err)
	}
}

func TestStructuredAssemblyPendingOrInvalidNeverCallsLive(t *testing.T) {
	for _, test := range []struct{ name, answer, job string }{
		{name: "invalid completed output", answer: `{"score":99}`},
		{name: "pending remote job", job: fakeJobName},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{}}}
			live := &structuredCacheClient{response: `{"score":3}`}
			runner := &fakeRunner{answers: map[string]string{"p": test.answer}}
			schema := MustSchemaOf[boundedScore]()
			req := Request{Prompt: "p", System: "s", JSON: true, Structured: true, Schema: schema, Metadata: CallMetadata{Stage: "assembly"}}
			ctx := generationContext("assembly")
			client := newPrefetchClient(live, runner, 10, quietLogger()).WithCache("m", store)
			if test.job != "" {
				store.jobs[persistentRequestKey("m", req)] = test.job
			} else {
				client.Prefetch(ctx, []Request{req})
			}
			result := boundedScore{Score: 2}
			if err := client.GenerateStructured(ctx, "p", "s", schema, &result); err == nil || live.calls != 0 || result.Score != 2 {
				t.Fatalf("pending or invalid result called live or changed output: result=%+v live=%d err=%v", result, live.calls, err)
			}
		})
	}
}

func TestStructuredBatchRequiresAtomicDurableOwnership(t *testing.T) {
	schema := MustSchemaOf[boundedScore]()
	req := Request{Prompt: "p", JSON: true, Structured: true, Schema: schema, Metadata: CallMetadata{Stage: "assembly"}}
	for _, store := range []BatchJobStore{nil, &memoryJobs{jobs: map[string]string{}}} {
		batch := &VertexBatch{store: store}
		_, err := batch.runNew(context.Background(), []Request{req})
		var pending *PendingBatchError
		if !errors.As(err, &pending) {
			t.Fatalf("unprotected job accepted: %v", err)
		}
	}
}

func TestStructuredBatchCacheReadErrorDoesNotBuyInference(t *testing.T) {
	live := &structuredCacheClient{response: `{"score":3}`}
	runner := &fakeRunner{answers: map[string]string{"p": `{"score":4}`}}
	schema := MustSchemaOf[boundedScore]()
	req := Request{Prompt: "p", System: "s", JSON: true, Structured: true, Schema: schema, Metadata: CallMetadata{Stage: "assembly"}}
	client := newPrefetchClient(live, runner, 10, quietLogger()).WithCache("m", unavailableCache{})
	ctx := generationContext("assembly")
	client.Prefetch(ctx, []Request{req})
	var result boundedScore
	err := client.GenerateStructured(ctx, "p", "s", schema, &result)
	var pending *PendingBatchError
	if !errors.As(err, &pending) || live.calls != 0 || len(runner.got) != 0 {
		t.Fatalf("cache error bought inference: err=%v live=%d batches=%d", err, live.calls, len(runner.got))
	}
}

func TestStructuredGroundingNeverReusesAssemblyPrefetch(t *testing.T) {
	live := &structuredCacheClient{response: `{"score":3}`}
	runner := &fakeRunner{answers: map[string]string{"p": `{"score":4}`}}
	schema := MustSchemaOf[boundedScore]()
	client := newPrefetchClient(live, runner, 10, quietLogger())
	client.Prefetch(context.Background(), []Request{{Prompt: "p", System: "s", JSON: true, Structured: true, Schema: schema, Metadata: CallMetadata{Stage: "grounding"}}})
	var result boundedScore
	if err := client.GenerateStructured(generationContext("grounding"), "p", "s", schema, &result); err != nil || len(runner.got) != 0 || live.calls != 1 || result.Score != 3 {
		t.Fatalf("grounding reused batch: err=%v live=%d batches=%d result=%+v", err, live.calls, len(runner.got), result)
	}
}

func TestStructuredBatchRecoversRemoteJobWithoutDuplicate(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	api := &fakeBatchAPI{states: []string{"JOB_STATE_RUNNING"}}
	batch, stop := newTestBatch(api, time.Millisecond, 150*time.Millisecond)
	batch.WithJobStore(db)
	type answer struct {
		Answer string `json:"answer"`
	}
	schema := MustSchemaOf[answer]()
	req := Request{Prompt: "resume", System: "s", JSON: true, Structured: true, Schema: schema, Metadata: CallMetadata{Stage: "assembly"}}
	_, err = batch.run(context.Background(), []Request{req})
	var pending *PendingBatchError
	if !errors.As(err, &pending) {
		stop()
		t.Fatalf("job did not remain pending: %v", err)
	}
	api.mu.Lock()
	api.states = []string{jobSucceeded}
	api.polls = 0
	api.createStatus = 500
	api.mu.Unlock()
	stop()
	restarted, stop := newTestBatch(api, time.Millisecond, time.Second)
	defer stop()
	restarted.WithJobStore(db)
	live := &structuredCacheClient{response: `{"answer":"online"}`}
	c := newPrefetchClient(live, restarted, 10, quietLogger()).WithCache("gemini-test", db)
	ctx := generationContext("assembly")
	c.Prefetch(ctx, []Request{req})
	var result answer
	if err := c.GenerateStructured(ctx, "resume", "s", schema, &result); err != nil || result.Answer != "resume" || live.calls != 0 {
		t.Fatalf("recovery failed or bought another call: %+v live=%d err=%v", result, live.calls, err)
	}
	if _, ok, err := db.GetBatchJob(persistentRequestKey("gemini-test", req)); err != nil || ok {
		t.Fatalf("validated result did not settle job: %v %v", ok, err)
	}
	c.Release()
	again := newPrefetchClient(live, restarted, 10, quietLogger()).WithCache("gemini-test", db)
	again.Prefetch(ctx, []Request{req})
	result = answer{}
	if err := again.GenerateStructured(ctx, "resume", "s", schema, &result); err != nil || result.Answer != "resume" || live.calls != 0 {
		t.Fatalf("cached result lost after restart: %+v live=%d err=%v", result, live.calls, err)
	}
}

func TestStructuredBatchDoesNotCreateAfterConcurrentCacheFill(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	api := &fakeBatchAPI{states: []string{jobSucceeded}}
	batch, stop := newTestBatch(api, time.Millisecond, time.Second)
	defer stop()
	batch.WithJobStore(db)
	req := Request{Prompt: "p", JSON: true, Structured: true, Schema: MustSchemaOf[boundedScore](), Metadata: CallMetadata{Stage: "assembly"}}
	if err := db.PutLLMCache(persistentRequestKey("gemini-test", req), `{"score":4}`); err != nil {
		t.Fatal(err)
	}
	_, err = batch.runNew(context.Background(), []Request{req})
	var pending *PendingBatchError
	if !errors.As(err, &pending) {
		t.Fatalf("existing result did not block creation: %v", err)
	}
	api.mu.Lock()
	created := api.created.DisplayName
	api.mu.Unlock()
	if created != "" {
		t.Fatalf("provider job created despite existing paid result: %q", created)
	}
}

func TestStructuredBatchWithMissingSchemaNeverSubmits(t *testing.T) {
	live := &structuredCacheClient{response: `{"score":3}`}
	runner := &fakeRunner{answers: map[string]string{"p": `{"score":4}`}}
	c := newPrefetchClient(live, runner, 10, quietLogger())
	req := Request{Prompt: "p", JSON: true, Structured: true, Metadata: CallMetadata{Stage: "assembly"}}
	c.Prefetch(generationContext("assembly"), []Request{req})
	if len(runner.got) != 0 || live.calls != 0 {
		t.Fatalf("unconstrained structured request submitted: batches=%d live=%d", len(runner.got), live.calls)
	}
}

func TestStructuredBatchReadinessRejectsNonStructuredJSONAndGroundingReuse(t *testing.T) {
	runner := &fakeRunner{answers: map[string]string{"p": "```json\n{\"score\":4}\n```"}}
	live := &structuredCacheClient{response: `{"score":3}`}
	schema := MustSchemaOf[boundedScore]()
	req := Request{Prompt: "p", JSON: true, Structured: true, Schema: schema, Metadata: CallMetadata{Stage: "assembly"}}
	c := newPrefetchClient(live, runner, 10, quietLogger())
	c.Prefetch(generationContext("assembly"), []Request{req})
	result := boundedScore{Score: 2}
	if c.Cached(req, &result) || result.Score != 2 {
		t.Fatalf("unconstrained result accepted or changed output: %+v", result)
	}
	runner.answers["p"] = `{"score":4}`
	c.Release()
	c.Prefetch(generationContext("assembly"), []Request{req})
	req.Metadata.Stage = "grounding"
	if c.Cached(req, &result) || result.Score != 2 {
		t.Fatalf("grounding reused assembly readiness: %+v", result)
	}
}

func TestStructuredTerminalMissingOutputStaysHeldForReview(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	api := &fakeBatchAPI{states: []string{jobSucceeded}}
	batch, stop := newTestBatch(api, time.Millisecond, time.Second)
	defer stop()
	batch.WithJobStore(db)
	req := Request{Prompt: "FAIL", JSON: true, Structured: true, Schema: MustSchemaOf[boundedScore](), Metadata: CallMetadata{Stage: "assembly"}}
	for range 2 {
		_, err := batch.run(context.Background(), []Request{req})
		var review *BatchReviewError
		if !errors.As(err, &review) {
			t.Fatalf("missing paid result must require review: %v", err)
		}
	}
	ref, found, err := db.GetBatchJob(persistentRequestKey("gemini-test", req))
	if err != nil || !found || BatchJobReferenceState(ref) != "review_required" {
		t.Fatalf("missing result lost durable guard: ref=%q found=%v err=%v", ref, found, err)
	}
}

func TestInvalidStructuredBatchResultIsDurablyHeld(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	api := &fakeBatchAPI{states: []string{jobSucceeded}}
	batch, stop := newTestBatch(api, time.Millisecond, time.Second)
	defer stop()
	batch.WithJobStore(db)
	live := &structuredCacheClient{response: `{"score":4}`}
	schema := MustSchemaOf[boundedScore]()
	req := Request{Prompt: "p", JSON: true, Structured: true, Schema: schema, Metadata: CallMetadata{Stage: "assembly"}}
	c := newPrefetchClient(live, batch, 10, quietLogger()).WithCache("gemini-test", db)
	ctx := generationContext("assembly")
	c.Prefetch(ctx, []Request{req})
	result := boundedScore{Score: 2}
	err = c.GenerateStructured(ctx, "p", "", schema, &result)
	var review *BatchReviewError
	if !errors.As(err, &review) || live.calls != 0 || result.Score != 2 {
		t.Fatalf("invalid paid result not held: err=%v calls=%d result=%+v", err, live.calls, result)
	}
	ref, found, err := db.GetBatchJob(persistentRequestKey("gemini-test", req))
	if err != nil || !found || BatchJobReferenceState(ref) != "review_required" {
		t.Fatalf("invalid result lost guard: ref=%q found=%v err=%v", ref, found, err)
	}
}

func TestStructuredAssemblyKeyRequiresMatchingDurableBatchStore(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	other, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	api := &fakeBatchAPI{states: []string{jobSucceeded}}
	batch, stop := newTestBatch(api, time.Millisecond, time.Second)
	defer stop()
	batch.WithJobStore(db)
	c := newPrefetchClient(&structuredCacheClient{}, batch, 10, quietLogger()).WithCache("gemini-test", db)
	req := Request{Prompt: "p", JSON: true, Structured: true, Schema: MustSchemaOf[boundedScore](), Metadata: CallMetadata{Stage: "assembly", SourceID: "source"}}
	key, err := c.StructuredAssemblyKey(req, db)
	if err != nil || key != structuredRequestKey("gemini-test", "p", "", req.Schema) {
		t.Fatalf("wrong durable key: %s %v", key, err)
	}
	if _, err := c.StructuredAssemblyKey(req, other); err == nil {
		t.Fatal("source fences accepted a different store")
	}
	req.AttemptToken = "verdict-attempt"
	if _, err := c.StructuredAssemblyKey(req, db); err == nil {
		t.Fatal("factual attempt accepted as reusable assembly")
	}
	req.AttemptToken = ""
	req.Metadata.Stage = "grounding"
	if _, err := c.StructuredAssemblyKey(req, db); err == nil {
		t.Fatal("grounding verdict accepted as reusable assembly")
	}
}

type pendingStructuredRunner struct{ calls int }

func (r *pendingStructuredRunner) run(_ context.Context, reqs []Request) (map[string]string, error) {
	r.calls++
	return nil, pendingRequests(reqs, nil)
}

func TestStructuredCachedAnswerNeverClearsRunningJob(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	schema := MustSchemaOf[boundedScore]()
	req := Request{Prompt: "p", JSON: true, Structured: true, Schema: schema, Metadata: CallMetadata{Stage: "assembly", SourceID: "source"}}
	key := persistentRequestKey("m", req)
	if err := db.PutLLMCache(key, `{"score":4}`); err != nil {
		t.Fatal(err)
	}
	if err := db.PutBatchJob([]string{key}, fakeJobName); err != nil {
		t.Fatal(err)
	}
	live := &structuredCacheClient{response: `{"score":3}`}
	runner := &pendingStructuredRunner{}
	c := newPrefetchClient(live, runner, 10, quietLogger()).WithCache("m", db)
	c.answers[requestKey(req.vertexRequest())] = prefetchedAnswer{text: `{"score":4}`}
	var result boundedScore
	if err := c.GenerateStructured(generationContext("assembly"), "p", "", schema, &result); err != nil || result.Score != 4 || live.calls != 0 {
		t.Fatalf("cached result failed: %+v %v", result, err)
	}
	if ref, found, err := db.GetBatchJob(key); err != nil || !found || ref != fakeJobName {
		t.Fatalf("running job deleted by cache hit: %q %v %v", ref, found, err)
	}
	c.Release()
	c.Prefetch(generationContext("assembly"), []Request{req})
	result = boundedScore{}
	err = c.GenerateStructured(generationContext("assembly"), "p", "", schema, &result)
	var pending *PendingBatchError
	if runner.calls != 1 || !errors.As(err, &pending) || live.calls != 0 {
		t.Fatalf("cached hit bypassed remote recovery: batches=%d live=%d err=%v", runner.calls, live.calls, err)
	}
}

func TestStructuredAssemblyBelowMinimumStillBatches(t *testing.T) {
	live := &structuredCacheClient{response: `{"score":3}`}
	runner := &fakeRunner{answers: map[string]string{"p": `{"score":4}`}}
	c := newPrefetchClient(live, runner, 10, quietLogger()).WithMinPrompts(5)
	schema := MustSchemaOf[boundedScore]()
	req := Request{Prompt: "p", JSON: true, Structured: true, Schema: schema, Metadata: CallMetadata{Stage: "assembly", SourceID: "source"}}
	ctx := generationContext("assembly")
	c.Prefetch(ctx, []Request{req})
	var result boundedScore
	if err := c.GenerateStructured(ctx, "p", "", schema, &result); err != nil || result.Score != 4 || live.calls != 0 || len(runner.got) != 1 {
		t.Fatalf("small batch stalled or ran live: result=%+v live=%d batches=%d err=%v", result, live.calls, len(runner.got), err)
	}
}

func TestStructuredBatchReadinessHoldsInvalidPaidOutput(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	api := &fakeBatchAPI{states: []string{jobSucceeded}}
	batch, stop := newTestBatch(api, time.Millisecond, time.Second)
	defer stop()
	batch.WithJobStore(db)
	live := &structuredCacheClient{response: `{"score":4}`}
	schema := MustSchemaOf[boundedScore]()
	req := Request{Prompt: "p", JSON: true, Structured: true, Schema: schema, Metadata: CallMetadata{Stage: "assembly", SourceID: "source"}}
	c := newPrefetchClient(live, batch, 10, quietLogger()).WithCache("gemini-test", db)
	c.Prefetch(generationContext("assembly"), []Request{req})
	result := boundedScore{Score: 2}
	if c.Cached(req, &result) || result.Score != 2 {
		t.Fatalf("invalid output consumed: %+v", result)
	}
	ref, found, err := db.GetBatchJob(persistentRequestKey("gemini-test", req))
	if err != nil || !found || BatchJobReferenceState(ref) != "review_required" || live.calls != 0 {
		t.Fatalf("invalid result not fenced: ref=%q found=%v live=%d err=%v", ref, found, live.calls, err)
	}
}

func TestGroundingBatchKeysAreScopedToOneSourceAndAttempt(t *testing.T) {
	schema := MustSchemaOf[boundedScore]()
	req := Request{Prompt: "p", System: "s", JSON: true, Structured: true, Schema: schema, AttemptToken: "attempt-a", Metadata: CallMetadata{Stage: "grounding", SourceID: "source-a"}}
	key := persistentRequestKey("m", req)
	for _, changed := range []Request{
		{Prompt: "p", System: "s", JSON: true, Structured: true, Schema: schema, AttemptToken: "attempt-b", Metadata: CallMetadata{Stage: "grounding", SourceID: "source-a"}},
		{Prompt: "p", System: "s", JSON: true, Structured: true, Schema: schema, AttemptToken: "attempt-a", Metadata: CallMetadata{Stage: "grounding", SourceID: "source-b"}},
		{Prompt: "p", System: "s", JSON: true, Structured: true, Schema: schema, AttemptToken: "attempt-a", Metadata: CallMetadata{Stage: "grounding_recheck", SourceID: "source-a"}},
		{Prompt: "p", System: "s", JSON: true, Structured: true, Schema: schema, Metadata: CallMetadata{Stage: "assembly", SourceID: "source-a"}},
	} {
		if persistentRequestKey("m", changed) == key {
			t.Fatalf("independent grounding attempt shared cache identity: %+v", changed.Metadata)
		}
		if requestKey(changed.vertexRequest()) != requestKey(req.vertexRequest()) {
			t.Fatal("attempt scope changed provider-visible source or prompt")
		}
	}
}

func TestUnsupportedGroundingRequestCannotShadowAssemblyBatch(t *testing.T) {
	live := &structuredCacheClient{response: `{"score":3}`}
	runner := &fakeRunner{answers: map[string]string{"p": `{"score":4}`}}
	c := newPrefetchClient(live, runner, 10, quietLogger())
	schema := MustSchemaOf[boundedScore]()
	grounding := Request{Prompt: "p", JSON: true, Structured: true, Schema: schema, AttemptToken: "grounding-attempt", Metadata: CallMetadata{Stage: "grounding", SourceID: "source"}}
	assembly := Request{Prompt: "p", JSON: true, Structured: true, Schema: schema, Metadata: CallMetadata{Stage: "assembly", SourceID: "source"}}
	ctx := generationContext("assembly")
	c.Prefetch(ctx, []Request{grounding, assembly})
	var result boundedScore
	if err := c.GenerateStructured(ctx, "p", "", schema, &result); err != nil || result.Score != 4 || live.calls != 0 || len(runner.got) != 1 {
		t.Fatalf("unsupported grounding shadowed assembly: result=%+v live=%d batches=%d err=%v", result, live.calls, len(runner.got), err)
	}
}

func TestStructuredBatchPermanentCreateRejectionIsHeldForReview(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	api := &fakeBatchAPI{states: []string{jobSucceeded}, createStatus: 400}
	batch, stop := newTestBatch(api, time.Millisecond, time.Second)
	defer stop()
	batch.WithJobStore(db)
	req := Request{Prompt: "p", JSON: true, Structured: true, Schema: MustSchemaOf[boundedScore](), Metadata: CallMetadata{Stage: "assembly", SourceID: "source"}}
	for range 2 {
		_, err := batch.run(context.Background(), []Request{req})
		var review *BatchReviewError
		if !errors.As(err, &review) {
			t.Fatalf("permanent rejection did not require review: %v", err)
		}
	}
	ref, found, err := db.GetBatchJob(persistentRequestKey("gemini-test", req))
	if err != nil || !found || BatchJobReferenceState(ref) != "review_required" {
		t.Fatalf("rejection guard missing: ref=%q found=%v err=%v", ref, found, err)
	}
}
