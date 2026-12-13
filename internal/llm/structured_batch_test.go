package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type structuredBatchReply struct {
	Answer string `json:"answer"`
}

func TestStructuredBatchWirePreservesConstrainedAndLegacyRequests(t *testing.T) {
	schema := MustSchemaOf[structuredBatchReply]()
	req := Request{Prompt: "p", System: "s", JSON: true, Schema: schema, Structured: true, Scope: "source/round"}
	got, _ := json.Marshal(req.vertexRequest())
	want := `{"contents":[{"role":"user","parts":[{"text":"p"}]}],"systemInstruction":{"parts":[{"text":"s"}]},"generationConfig":{"responseMimeType":"application/json","responseSchema":{"type":"OBJECT","properties":{"answer":{"type":"STRING"}},"required":["answer"],"propertyOrdering":["answer"]},"maxOutputTokens":65536}}`
	if string(got) != want {
		t.Fatalf("structured wire differs:\n%s", got)
	}
	req.Structured = false
	legacy, _ := json.Marshal(req.vertexRequest())
	if string(legacy) != `{"contents":[{"role":"user","parts":[{"text":"p"}]}],"systemInstruction":{"parts":[{"text":"s"}]},"generationConfig":{"responseMimeType":"application/json"}}` {
		t.Fatalf("legacy JSON changed: %s", legacy)
	}
	if persistentRequestKey("m", req) == persistentRequestKey("m", Request{Prompt: "p", System: "s", JSON: true, Schema: schema, Structured: true, Scope: "source/round"}) {
		t.Fatal("structured job/cache collides with unconstrained JSON")
	}
}

func TestStructuredBatchGroupsCallsAndReplaysAfterReleaseAndRestart(t *testing.T) {
	api := &fakeBatchAPI{states: []string{jobSucceeded}}
	var posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/batchPredictionJobs") {
			posts.Add(1)
		}
		api.ServeHTTP(w, r)
	}))
	defer server.Close()
	store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{}}}
	batch := reviewTestBatch(server, store)
	live := &structuredCacheClient{response: `{"answer":"online"}`}
	client := newPrefetchClient(live, batch, 100, quietLogger()).WithCache("gemini-test", store).WithMinPrompts(20)
	ctx, session := WithStructuredBatch(context.Background())
	schema := MustSchemaOf[structuredBatchReply]()
	for _, id := range []string{"first", "second", "third"} {
		callctx := WithBatchScope(WithBatchScope(WithCallMetadata(ctx, CallMetadata{Stage: "grounding", SourceID: id}), "policy/"+id), "round-1")
		var out structuredBatchReply
		var pending *PendingBatchError
		if err := client.GenerateStructured(callctx, id, "system", schema, &out); !errors.As(err, &pending) {
			t.Fatalf("%s did not suspend: %v", id, err)
		}
	}
	if posts.Load() != 0 || live.calls != 0 {
		t.Fatal("collection sent requests before flush")
	}
	gotEligible := 0
	if !session.Flush(ctx, func(req Request) bool {
		gotEligible++
		if req.Scope != "policy/"+req.Metadata.SourceID+"/round-1" || !req.Structured {
			t.Fatalf("lost scope/metadata: %+v", req)
		}
		return true
	}) {
		t.Fatal("collected work did not flush")
	}
	if posts.Load() != 1 || gotEligible != 3 || live.calls != 0 {
		t.Fatalf("grouped batch: posts=%d eligible=%d live=%d", posts.Load(), gotEligible, live.calls)
	}
	client.Release()
	restarted := newPrefetchClient(live, batch, 100, quietLogger()).WithCache("gemini-test", store)
	for _, id := range []string{"first", "second", "third"} {
		callctx := WithBatchScope(WithBatchScope(WithCallMetadata(context.Background(), CallMetadata{Stage: "grounding", SourceID: id}), "policy/"+id), "round-1")
		var out structuredBatchReply
		if err := restarted.GenerateStructured(callctx, id, "system", schema, &out); err != nil || out.Answer != id {
			t.Fatalf("durable result %s: %+v %v", id, out, err)
		}
	}
	if posts.Load() != 1 || live.calls != 0 || len(store.jobs) != 0 {
		t.Fatalf("replay bought work or lost cleanup: posts=%d live=%d jobs=%v", posts.Load(), live.calls, store.jobs)
	}
}

func TestStructuredBatchRetainsTypedTerminalArtifactsAndLargeAnswers(t *testing.T) {
	req := Request{Prompt: "check", JSON: true, Structured: true, Schema: MustSchemaOf[structuredBatchReply](), Scope: "round"}
	for _, tc := range []struct {
		name, text, reason string
		wantError          string
	}{
		{name: "truncated", text: `{"answer":"partial`, reason: "MAX_TOKENS", wantError: "finish"},
		{name: "safety", text: `{"answer":"blocked"}`, reason: "SAFETY", wantError: "finish"},
		{name: "invalid output", text: `{"answer":42}`, wantError: "output"},
		{name: "large valid", text: `{"answer":"` + strings.Repeat("a", 70<<10) + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answers := map[string]string{}
			tally, err := collectBatchOutput(strings.NewReader(echoedLineWithReason(req.vertexRequest(), tc.text, tc.reason)), wantedRequests([]Request{req}), answers)
			if err != nil || tally.answered != 1 {
				t.Fatalf("terminal artifact lost: tally=%+v err=%v", tally, err)
			}
			var artifact structuredBatchArtifact
			if json.Unmarshal([]byte(answers[keyOf(req)]), &artifact) != nil || !artifact.valid() {
				t.Fatal("response was not retained as replayable artifact")
			}
			out := structuredBatchReply{Answer: "untouched"}
			err = artifact.decode(&out)
			switch tc.wantError {
			case "finish":
				var finish *FinishReasonError
				if !errors.As(err, &finish) || finish.Reason != tc.reason || out.Answer != "untouched" {
					t.Fatalf("finish semantics changed: %+v %v", out, err)
				}
			case "output":
				var output *OutputError
				if !errors.As(err, &output) || out.Answer != "untouched" {
					t.Fatalf("output semantics changed: %+v %v", out, err)
				}
			default:
				if err != nil || len(out.Answer) != 70<<10 {
					t.Fatalf("valid >64KiB answer rejected: %d %v", len(out.Answer), err)
				}
			}
		})
	}
}

func TestStructuredBatchManifestRecoversPaidWorkWithAdmissionClosed(t *testing.T) {
	api := &fakeBatchAPI{states: []string{"JOB_STATE_RUNNING"}}
	batch, stop := newTestBatch(api, time.Millisecond, 8*time.Millisecond)
	defer stop()
	store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{}}}
	batch.WithJobStore(store)
	live := &structuredCacheClient{response: `{"answer":"online"}`}
	gate := paidadmission.New()
	gate.Release()
	client := newPrefetchClient(live, batch, 100, quietLogger()).WithCache("gemini-test", store).WithPaidAdmission(gate)
	ctx, session := WithStructuredBatch(context.Background())
	ctx = WithBatchScope(WithCallMetadata(ctx, CallMetadata{Stage: "grounding", SourceID: "retained"}), "stable-round")
	req := Request{Prompt: "retained", System: "system", JSON: true, Structured: true, Scope: "stable-round", Schema: MustSchemaOf[structuredBatchReply](), Metadata: CallMetadata{Stage: "grounding", SourceID: "retained"}}
	key := persistentRequestKey("gemini-test", req)
	var out structuredBatchReply
	var pending *PendingBatchError
	if err := client.GenerateStructured(ctx, req.Prompt, req.System, req.Schema, &out); !errors.As(err, &pending) {
		t.Fatalf("collection did not suspend: %v", err)
	}
	if session.Flush(ctx, nil) {
		t.Fatal("unfinished job reported completed progress")
	}
	var manifest struct {
		Request  *Request
		Model    string
		SourceID string `json:"source_id"`
	}
	if json.Unmarshal([]byte(store.values[key]), &manifest) != nil || manifest.Request == nil || manifest.Model != "gemini-test" || manifest.SourceID != "retained" {
		t.Fatal("paid request lacks recoverable exact manifest")
	}
	if len(store.jobs) != 1 {
		t.Fatalf("paid association lost: %v", store.jobs)
	}
	gate.Hold()
	api.mu.Lock()
	api.states = []string{jobSucceeded}
	api.polls = 0
	api.mu.Unlock()
	restarted := newPrefetchClient(live, batch, 100, quietLogger()).WithCache("gemini-test", store).WithPaidAdmission(gate)
	restarted.RecoverStructuredRequests(context.Background(), []string{key, "unrecognized"})
	var terminal struct {
		SourceID string `json:"source_id"`
		Request  *Request
	}
	if json.Unmarshal([]byte(store.values[key]), &terminal) != nil || terminal.SourceID != "retained" || terminal.Request != nil {
		t.Fatal("terminal artifact lost immutable source identity")
	}
	if len(store.jobs) != 1 {
		t.Fatal("recovery accepted output before normal typed consumption")
	}
	if err := restarted.GenerateStructured(ctx, req.Prompt, req.System, req.Schema, &out); err != nil || out.Answer != "retained" || live.calls != 0 {
		t.Fatalf("closed recovery: %+v live=%d err=%v", out, live.calls, err)
	}
	if len(store.jobs) != 0 {
		t.Fatal("typed acceptance did not release association")
	}
}

func TestStructuredBatchRejectsMisboundSavedArtifact(t *testing.T) {
	api := &fakeBatchAPI{states: []string{jobSucceeded}}
	batch, stop := newTestBatch(api, time.Millisecond, time.Second)
	defer stop()
	store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{}}}
	batch.WithJobStore(store)
	req := Request{Prompt: "current", JSON: true, Structured: true, Schema: MustSchemaOf[structuredBatchReply](), Scope: "current-round", Metadata: CallMetadata{Stage: "grounding"}}
	key := persistentRequestKey("gemini-test", req)
	// A response copied under a different request key must not satisfy this round.
	store.values[key] = `{"version":1,"model":"gemini-test","request_key":"another-request","response":{"candidates":[{"content":{"parts":[{"text":"{\"answer\":\"wrong\"}"}]},"finishReason":"STOP"}]}}`
	live := &structuredCacheClient{response: `{"answer":"online"}`}
	client := newPrefetchClient(live, batch, 100, quietLogger()).WithCache("gemini-test", store)
	ctx, session := WithStructuredBatch(context.Background())
	ctx = WithBatchScope(WithCallMetadata(ctx, req.Metadata), req.Scope)
	out := structuredBatchReply{Answer: "untouched"}
	var pending *PendingBatchError
	if err := client.GenerateStructured(ctx, req.Prompt, "", req.Schema, &out); !errors.As(err, &pending) || out.Answer != "untouched" || live.calls != 0 {
		t.Fatalf("misbound result accepted: %+v %v", out, err)
	}
	if session.Flush(ctx, nil) {
		t.Fatal("corrupt cache caused new work")
	}
}

func TestStructuredBatchAdmissionEligibilityAndManifestFailureNeverSubmit(t *testing.T) {
	for _, condition := range []string{"closed before collection", "closed during eligibility", "stale eligibility", "cancelled before flush", "manifest write failure"} {
		t.Run(condition, func(t *testing.T) {
			api := &fakeBatchAPI{states: []string{jobSucceeded}}
			batch, stop := newTestBatch(api, time.Millisecond, time.Second)
			defer stop()
			store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{}}}
			batch.WithJobStore(store)
			live := &structuredCacheClient{response: `{"answer":"online"}`}
			gate := paidadmission.New()
			gate.Release()
			client := newPrefetchClient(live, batch, 100, quietLogger()).WithCache("gemini-test", store).WithPaidAdmission(gate)
			ctx, session := WithStructuredBatch(context.Background())
			ctx = WithBatchScope(WithCallMetadata(ctx, CallMetadata{Stage: "grounding"}), "stable-round")
			if condition == "closed before collection" {
				gate.Hold()
			}
			var out structuredBatchReply
			err := client.GenerateStructured(ctx, "p", "s", MustSchemaOf[structuredBatchReply](), &out)
			var pending *PendingBatchError
			if !errors.As(err, &pending) && !errors.Is(err, paidadmission.ErrDeferred) {
				t.Fatalf("did not suspend safely: %v", err)
			}
			eligible := func(Request) bool { return true }
			if condition == "closed during eligibility" {
				eligible = func(Request) bool { gate.Hold(); return true }
			}
			if condition == "stale eligibility" {
				eligible = func(Request) bool { return false }
			}
			if condition == "manifest write failure" {
				store.putErr = errors.New("disk unavailable")
			}
			if condition == "cancelled before flush" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if session.Flush(ctx, eligible) {
				t.Fatal("unsent work reported completed progress")
			}
			if api.created.Model != "" || len(api.uploadBody) > 0 || live.calls != 0 || len(store.jobs) != 0 {
				t.Fatalf("inadmissible request escaped: created=%s live=%d jobs=%v", api.created.Model, live.calls, store.jobs)
			}
		})
	}
}

func TestStructuredBatchUnknownCreateIsHeldWithoutAnotherPOST(t *testing.T) {
	var posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/upload/"):
			w.Write([]byte(`{}`))
		case r.Method == http.MethodPost:
			posts.Add(1)
			http.Error(w, "unknown create result", 500)
		default:
			w.Write([]byte(`{"batchPredictionJobs":[]}`))
		}
	}))
	defer server.Close()
	store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{}}}
	batch := reviewTestBatch(server, store)
	live := &structuredCacheClient{response: `{"answer":"online"}`}
	client := newPrefetchClient(live, batch, 100, quietLogger()).WithCache("gemini-test", store)
	for range 3 {
		ctx, session := WithStructuredBatch(context.Background())
		ctx = WithBatchScope(WithCallMetadata(ctx, CallMetadata{Stage: "grounding"}), "same-round")
		var out structuredBatchReply
		var pending *PendingBatchError
		if err := client.GenerateStructured(ctx, "unknown", "s", MustSchemaOf[structuredBatchReply](), &out); !errors.As(err, &pending) {
			t.Fatalf("unknown create lost suspension: %v", err)
		}
		if session.Flush(ctx, nil) {
			t.Fatal("unknown paid outcome reported terminal progress")
		}
		client.Release()
	}
	if posts.Load() != 1 || live.calls != 0 || len(store.jobs) != 1 {
		t.Fatalf("unknown create duplicated: posts=%d live=%d jobs=%v", posts.Load(), live.calls, store.jobs)
	}
}

func TestStructuredBatchDeepSchemaAndUnscopedCallsKeepOnlineSemantics(t *testing.T) {
	api := &fakeBatchAPI{states: []string{jobSucceeded}}
	batch, stop := newTestBatch(api, time.Millisecond, time.Second)
	defer stop()
	store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{}}}
	batch.WithJobStore(store)
	live := &structuredCacheClient{response: `{"answer":"online"}`}
	client := newPrefetchClient(live, batch, 100, quietLogger()).WithCache("gemini-test", store)
	deep := &Schema{Type: TypeString}
	for range 6 {
		deep = &Schema{Type: TypeObject, Properties: map[string]*Schema{"nested": deep}}
	}
	ctx, session := WithStructuredBatch(context.Background())
	for _, tc := range []struct {
		stage, scope string
		schema       *Schema
	}{{"assembly", "stable", MustSchemaOf[structuredBatchReply]()}, {"grounding_repair", "stable", MustSchemaOf[structuredBatchReply]()}, {"grounding", "", MustSchemaOf[structuredBatchReply]()}, {"grounding", "stable", deep}} {
		callctx := WithBatchScope(WithCallMetadata(ctx, CallMetadata{Stage: tc.stage}), tc.scope)
		var out structuredBatchReply
		if err := client.GenerateStructured(callctx, "p", "s", tc.schema, &out); err != nil || out.Answer != "online" {
			t.Fatalf("existing online stage altered: %+v %v", out, err)
		}
	}
	if session.Flush(ctx, nil) || api.created.Model != "" || live.calls != 4 {
		t.Fatalf("ineligible stage queued: calls=%d", live.calls)
	}
}

func TestStructuredBatchIdenticalWireKeepsAuthorizedSamplesSeparate(t *testing.T) {
	var posts atomic.Int32
	var mu sync.Mutex
	var uploaded []vertexRequest
	jobs := map[string]int{}
	files := map[string]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/upload/"):
			uploaded = nil
			decoder := json.NewDecoder(r.Body)
			for {
				var line struct {
					Request vertexRequest `json:"request"`
				}
				if err := decoder.Decode(&line); err == io.EOF {
					break
				} else if err != nil {
					t.Error(err)
					break
				}
				uploaded = append(uploaded, line.Request)
			}
			w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/batchPredictionJobs"):
			n := int(posts.Add(1))
			name := fmt.Sprintf("%s-%d", fakeJobName, n)
			jobs[name] = n
			if len(uploaded) != 1 {
				t.Errorf("same wire attempts must be isolated, got %d rows", len(uploaded))
			}
			var lines []string
			for _, req := range uploaded {
				lines = append(lines, echoedLine(req, "", fmt.Sprintf(`{"answer":"sample-%d"}`, n)))
			}
			files[fmt.Sprintf("results/%d/predictions.jsonl", n)] = strings.Join(lines, "\n")
			json.NewEncoder(w).Encode(map[string]any{"name": name, "state": "JOB_STATE_PENDING"})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/"):
			name := strings.TrimPrefix(r.URL.Path, "/v1/")
			n := jobs[name]
			json.NewEncoder(w).Encode(map[string]any{"name": name, "state": jobSucceeded, "outputInfo": map[string]string{"gcsOutputDirectory": fmt.Sprintf("gs://bkt/results/%d", n)}})
		case r.URL.Path == "/storage/v1/b/bkt/o":
			var items []map[string]string
			for name := range files {
				if strings.HasPrefix(name, r.URL.Query().Get("prefix")) {
					items = append(items, map[string]string{"name": name})
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"items": items})
		default:
			w.Write([]byte(files[strings.TrimPrefix(r.URL.Path, "/storage/v1/b/bkt/o/")]))
		}
	}))
	defer server.Close()
	store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{}}}
	batch := reviewTestBatch(server, store)
	live := &structuredCacheClient{response: `{"answer":"online"}`}
	client := newPrefetchClient(live, batch, 100, quietLogger()).WithCache("gemini-test", store)
	ctx, session := WithStructuredBatch(context.Background())
	schema := MustSchemaOf[structuredBatchReply]()
	for _, scope := range []string{"first-round", "second-round"} {
		callctx := WithBatchScope(WithCallMetadata(ctx, CallMetadata{Stage: "grounding"}), scope)
		var out structuredBatchReply
		var pending *PendingBatchError
		if err := client.GenerateStructured(callctx, "same", "s", schema, &out); !errors.As(err, &pending) {
			t.Fatal(err)
		}
	}
	if !session.Flush(ctx, nil) || posts.Load() != 2 || len(store.jobs) != 2 {
		t.Fatalf("authorized samples were coalesced: posts=%d jobs=%v", posts.Load(), store.jobs)
	}
	for i, scope := range []string{"first-round", "second-round"} {
		callctx := WithBatchScope(WithCallMetadata(context.Background(), CallMetadata{Stage: "grounding"}), scope)
		var out structuredBatchReply
		if err := client.GenerateStructured(callctx, "same", "s", schema, &out); err != nil || out.Answer != fmt.Sprintf("sample-%d", i+1) {
			t.Fatalf("scope %s got another sample: %+v %v", scope, out, err)
		}
	}
	if len(store.jobs) != 0 || live.calls != 0 {
		t.Fatal("sample replay bought work or lost cleanup")
	}
}

func TestStructuredBatchCachedReadsResponseNotEnvelope(t *testing.T) {
	req := Request{Prompt: "cached", JSON: true, Structured: true, Scope: "round", Schema: MustSchemaOf[structuredBatchReply](), Metadata: CallMetadata{Stage: "grounding"}}
	batch, store, posts, _ := admissionBatchFixture(t, []Request{req}, []string{`{"answer":"cached"}`})
	live := &structuredCacheClient{response: `{"answer":"online"}`}
	client := newPrefetchClient(live, batch, 100, quietLogger()).WithCache("gemini-test", store)
	ctx, session := WithStructuredBatch(context.Background())
	ctx = WithBatchScope(WithCallMetadata(ctx, req.Metadata), req.Scope)
	var out structuredBatchReply
	if err := client.GenerateStructured(ctx, req.Prompt, "", req.Schema, &out); err == nil {
		t.Fatal("request did not wait for existing output")
	}
	if !session.Flush(ctx, nil) {
		t.Fatal("existing output did not become ready")
	}
	if !client.Cached(req, &out) || out.Answer != "cached" {
		t.Fatalf("artifact envelope mistaken for typed response: %+v", out)
	}
	if posts.Load() != 0 || live.calls != 0 {
		t.Fatal("cache read bought inference")
	}
}

func TestStructuredBatchCreateRedirectNeverReplaysPaidPOST(t *testing.T) {
	var posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/upload/"):
			w.Write([]byte(`{}`))
		case r.Method == http.MethodPost:
			posts.Add(1)
			if r.URL.Path == "/replayed" {
				w.Write([]byte(`{"name":"projects/p/locations/eu/batchPredictionJobs/redirected"}`))
				return
			}
			http.Redirect(w, r, "/replayed", http.StatusTemporaryRedirect)
		default:
			w.Write([]byte(`{"batchPredictionJobs":[]}`))
		}
	}))
	defer server.Close()
	store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{}}}
	batch := reviewTestBatch(server, store)
	client := newPrefetchClient(&structuredCacheClient{}, batch, 100, quietLogger()).WithCache("gemini-test", store)
	ctx, session := WithStructuredBatch(context.Background())
	ctx = WithBatchScope(WithCallMetadata(ctx, CallMetadata{Stage: "grounding"}), "round")
	var out structuredBatchReply
	_ = client.GenerateStructured(ctx, "p", "s", MustSchemaOf[structuredBatchReply](), &out)
	if session.Flush(ctx, nil) || posts.Load() != 1 {
		t.Fatalf("non-retried create followed redirect: posts=%d", posts.Load())
	}
	for _, ref := range store.jobs {
		if !strings.HasPrefix(ref, creationIntentPrefix) {
			t.Fatalf("ambiguous original intent replaced: %s", ref)
		}
	}
}

func TestStructuredBatchDoesNotCopyOlderJobAnswerIntoUnknownSameWireAttempt(t *testing.T) {
	old := Request{Prompt: "same", System: "s", JSON: true, Structured: true, Scope: "old", Schema: MustSchemaOf[structuredBatchReply](), Metadata: CallMetadata{Stage: "grounding"}}
	batch, store, _, _ := admissionBatchFixture(t, []Request{old}, []string{`{"answer":"old-result"}`})
	base := batch.httpClient.Transport
	batch.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/batchPredictionJobs") {
			return &http.Response{StatusCode: 500, Body: io.NopCloser(strings.NewReader("unknown new job")), Header: make(http.Header), Request: r}, nil
		}
		return base.RoundTrip(r)
	})
	client := newPrefetchClient(&structuredCacheClient{}, batch, 100, quietLogger()).WithCache("gemini-test", store)
	ctx, session := WithStructuredBatch(context.Background())
	for _, scope := range []string{"old", "new"} {
		var out structuredBatchReply
		_ = client.GenerateStructured(WithBatchScope(WithCallMetadata(ctx, old.Metadata), scope), old.Prompt, old.System, old.Schema, &out)
	}
	if !session.Flush(ctx, nil) {
		t.Fatal("old paid result did not progress")
	}
	out := structuredBatchReply{Answer: "untouched"}
	var pending *PendingBatchError
	err := client.GenerateStructured(WithBatchScope(WithCallMetadata(context.Background(), old.Metadata), "new"), old.Prompt, old.System, old.Schema, &out)
	if !errors.As(err, &pending) || out.Answer != "untouched" {
		t.Fatalf("old response accepted for unknown new job: %+v %v", out, err)
	}
}

func TestStructuredBatchRejectsSourceMetadataDrift(t *testing.T) {
	api := &fakeBatchAPI{states: []string{jobSucceeded}}
	batch, stop := newTestBatch(api, time.Millisecond, time.Second)
	defer stop()
	store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{}}}
	batch.WithJobStore(store)
	req := Request{Prompt: "current", JSON: true, Structured: true, Schema: MustSchemaOf[structuredBatchReply](), Scope: "same-scope", Metadata: CallMetadata{Stage: "grounding", SourceID: "current-source"}}
	key := persistentRequestKey("gemini-test", req)
	store.values[key] = fmt.Sprintf(`{"version":1,"model":"gemini-test","request_key":%q,"source_id":"different-source","response":{"candidates":[{"content":{"parts":[{"text":"{\"answer\":\"wrong\"}"}]},"finishReason":"STOP"}]}}`, key)
	client := newPrefetchClient(&structuredCacheClient{}, batch, 100, quietLogger()).WithCache("gemini-test", store)
	ctx, session := WithStructuredBatch(context.Background())
	ctx = WithBatchScope(WithCallMetadata(ctx, req.Metadata), req.Scope)
	out := structuredBatchReply{Answer: "untouched"}
	var pending *PendingBatchError
	if err := client.GenerateStructured(ctx, req.Prompt, "", req.Schema, &out); !errors.As(err, &pending) || out.Answer != "untouched" {
		t.Fatalf("source metadata drift accepted: %+v %v", out, err)
	}
	if session.Flush(ctx, nil) {
		t.Fatal("source drift bought work")
	}
}
