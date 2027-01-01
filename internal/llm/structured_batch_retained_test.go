package llm

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/paidadmission"
)

// newRetainedBatch serves api and counts create POSTs. flushPending submits a
// session whose job stays RUNNING and ends that phase at the first poll: polling
// begins only after the create ACK has saved its exact job. The long maxWait is
// a safety timeout that a correct run never reaches.
func newRetainedBatch(t *testing.T, api *fakeBatchAPI) (*VertexBatch, *combinedMemoryStore, *atomic.Int32, func(context.Context, *StructuredBatch)) {
	t.Helper()
	posts := &atomic.Int32{}
	var onPoll atomic.Pointer[context.CancelFunc]
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/batchPredictionJobs") {
			posts.Add(1)
			// The shared fake is one job at a time; each newly submitted
			// job must generate its own echoed output, not the first job's.
			api.mu.Lock()
			api.filesAfterJob = nil
			api.mu.Unlock()
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/"+fakeJobName {
			if cancel := onPoll.Swap(nil); cancel != nil {
				(*cancel)()
			}
		}
		api.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{}}}
	batch := reviewTestBatch(server, store)
	batch.maxWait = 30 * time.Second
	flushPending := func(ctx context.Context, session *StructuredBatch) {
		t.Helper()
		phase, cancel := context.WithCancel(ctx)
		defer cancel()
		onPoll.Store(&cancel)
		session.Flush(phase, nil)
		if onPoll.Swap(nil) != nil {
			t.Fatal("phase did not reach the acknowledged-job poll")
		}
	}
	return batch, store, posts, flushPending
}

// Compatibility recovery may observe the old exact association, never buy a
// replacement request. It uses the real normal batch protocol and cache codec.
func TestRetainedStructuredRecoversWithoutCreatingOrFallingLive(t *testing.T) {
	for _, kind := range []string{"existing", "missing", "manifest-only", "wrong-source", "wrong-model", "changed-prompt", "changed-schema", "changed-scope", "review", "canceled", "store-write-error"} {
		t.Run(kind, func(t *testing.T) {
			api := &fakeBatchAPI{states: []string{"JOB_STATE_RUNNING"}}
			batch, store, posts, flushPending := newRetainedBatch(t, api)
			live := &structuredCacheClient{response: `{"answer":"online"}`}
			client := newPrefetchClient(live, batch, 100, quietLogger()).WithCache("gemini-test", store)
			req := Request{Prompt: "retained", System: "system", JSON: true, Structured: true, Scope: "grounding:old/initial", Schema: MustSchemaOf[structuredBatchReply](), Metadata: CallMetadata{Stage: "grounding", SourceID: "source"}}
			ctx, session := WithStructuredBatch(context.Background())
			ctx = WithBatchScope(WithCallMetadata(ctx, req.Metadata), req.Scope)
			var out structuredBatchReply
			var pending *PendingBatchError
			if err := client.GenerateStructured(ctx, req.Prompt, req.System, req.Schema, &out); !errors.As(err, &pending) {
				t.Fatal(err)
			}
			flushPending(ctx, session)
			if posts.Load() != 1 {
				t.Fatalf("fixture posts=%d", posts.Load())
			}
			key := persistentRequestKey("gemini-test", req)
			if kind == "missing" {
				delete(store.values, key)
				delete(store.jobs, key)
			}
			if kind == "manifest-only" {
				delete(store.jobs, key)
			}
			if kind == "review" {
				store.jobs[key] = batchReviewPrefix + "synthetic"
			}
			if kind == "store-write-error" {
				store.putErr = errors.New("synthetic store unavailable")
				delete(store.values, key)
			}
			if kind == "wrong-source" {
				req.Metadata.SourceID = "other"
			}
			if kind == "wrong-model" {
				client.model = "other"
			}
			if kind == "changed-prompt" {
				req.Prompt += "changed"
			}
			if kind == "changed-schema" {
				req.Schema = MustSchemaOf[structuredBatchReply]()
				req.Schema.Description = "different contract"
			}
			if kind == "changed-scope" {
				req.Scope = "other-round"
			}
			api.mu.Lock()
			api.states = []string{jobSucceeded}
			api.polls = 0
			api.mu.Unlock()
			ctx, session = WithStructuredBatch(context.Background())
			ctx = WithBatchScope(WithCallMetadata(ctx, req.Metadata), req.Scope)
			if kind == "canceled" {
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = canceled
			}
			recovery := RecoverGroundingSequence(client)
			err := recovery.GenerateStructured(ctx, req.Prompt, req.System, req.Schema, &out)
			if kind == "existing" {
				if err != nil || out.Answer != "retained" {
					t.Fatalf("retained resume: %+v %v", out, err)
				}
				// Exact terminal artifact remains reusable after normal association cleanup.
				if err := recovery.GenerateStructured(ctx, req.Prompt, req.System, req.Schema, &out); err != nil {
					t.Fatal(err)
				}
			} else if err == nil || out.Answer != "" {
				t.Fatalf("unproven retained result accepted: %+v %v", out, err)
			}
			// Only a request without a saved copy and without a job was never
			// sent. The caller may send that one; it must not do so for a job
			// that may have been paid for. A changed request was never sent in
			// this form, and the answer to the earlier form does not fit it.
			neverSent := map[string]bool{"missing": true, "changed-prompt": true, "changed-schema": true}[kind]
			if errors.Is(err, ErrRequestNeverSent) != neverSent {
				t.Fatalf("never sent = %v, want %v: %v", !neverSent, neverSent, err)
			}
			session.Flush(ctx, nil)
			if posts.Load() != 1 || live.calls != 0 {
				t.Fatalf("recovery created work: posts=%d live=%d", posts.Load(), live.calls)
			}
		})
	}
	// An unsupported client cannot silently turn migration into an online call.
	live := &structuredCacheClient{response: `{"answer":"online"}`}
	var out structuredBatchReply
	if err := RecoverGroundingSequence(live).GenerateStructured(context.Background(), "p", "s", MustSchemaOf[structuredBatchReply](), &out); err == nil || live.calls != 0 {
		t.Fatalf("unsupported client called: %d %v", live.calls, err)
	}
}

// A legacy pending initial request may finish after upgrade and legitimately
// introduce its first dependent evidence check. The child's exact source and
// base scope are bound to typed initial consumption in this invocation.
func TestRetainedStructuredSequenceCreatesOnlyProvenNewEvidenceChild(t *testing.T) {
	for _, kind := range []string{"new-child", "no-first-proof", "invalid-first-output", "wrong-source", "wrong-scope", "wrong-role", "changed-model", "closed", "no-session", "orphan-child", "creating-child", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			api := &fakeBatchAPI{states: []string{"JOB_STATE_RUNNING"}}
			batch, store, posts, flushPending := newRetainedBatch(t, api)
			live := &structuredCacheClient{response: `{"answer":"online"}`}
			client := newPrefetchClient(live, batch, 100, quietLogger()).WithCache("gemini-test", store)
			schema := MustSchemaOf[structuredBatchReply]()
			metadata := CallMetadata{Stage: "grounding", SourceID: "source"}
			const scope = "grounding:old/initial"
			ctx, session := WithStructuredBatch(context.Background())
			ctx = WithBatchScope(WithCallMetadata(ctx, metadata), scope)
			var out structuredBatchReply
			if err := client.GenerateStructured(ctx, "initial", "system", schema, &out); err == nil {
				t.Fatal("initial not suspended")
			}
			flushPending(ctx, session)
			if posts.Load() != 1 {
				t.Fatalf("fixture initial posts=%d", posts.Load())
			}
			api.mu.Lock()
			api.states = []string{jobSucceeded}
			api.polls = 0
			api.mu.Unlock()
			recovery := RecoverGroundingSequence(client)
			if kind != "no-first-proof" {
				var result any = &out
				if kind == "invalid-first-output" {
					var incompatible int
					result = &incompatible
				}
				err := recovery.GenerateStructured(ctx, "initial", "system", schema, result)
				if (kind == "invalid-first-output") != (err != nil) {
					t.Fatalf("initial typed proof: %v", err)
				}
			}
			childMetadata := metadata
			childMetadata.Stage = "grounding_evidence_repair"
			childCtx, childSession := WithStructuredBatch(context.Background())
			childCtx = WithBatchScope(WithCallMetadata(childCtx, childMetadata), scope)
			child := Request{Prompt: "child", System: "evidence", JSON: true, Structured: true, Scope: scope, Schema: schema, Metadata: childMetadata}
			baseline := int32(1)
			if kind == "orphan-child" {
				api.mu.Lock()
				api.states = []string{"JOB_STATE_RUNNING"}
				api.polls = 0
				api.mu.Unlock()
				if err := client.GenerateStructured(childCtx, child.Prompt, child.System, schema, &out); err == nil {
					t.Fatal("old child not pending")
				}
				flushPending(childCtx, childSession)
				delete(store.jobs, persistentRequestKey("gemini-test", child))
				baseline = 2
			}
			if kind == "creating-child" {
				store.jobs[persistentRequestKey("gemini-test", child)] = creationIntentPrefix + "unknown"
			}
			switch kind {
			case "wrong-source":
				childMetadata.SourceID = "other"
			case "wrong-role":
				childMetadata.Stage = "grounding_repair"
			case "changed-model":
				client.model = "changed"
			case "closed":
				gate := paidadmission.New()
				gate.Hold()
				client.WithPaidAdmission(gate)
			}
			childCtx, childSession = WithStructuredBatch(context.Background())
			if kind == "no-session" {
				childCtx = context.Background()
			}
			childCtx = WithCallMetadata(childCtx, childMetadata)
			childScope := scope
			if kind == "wrong-scope" {
				childScope += "/unexpected"
			}
			childCtx = WithBatchScope(childCtx, childScope)
			if kind == "canceled" {
				canceled, cancel := context.WithCancel(childCtx)
				cancel()
				childCtx = canceled
			}
			out = structuredBatchReply{}
			if err := recovery.GenerateStructured(childCtx, child.Prompt, child.System, schema, &out); err == nil {
				t.Fatalf("new/held child bypassed collection: %+v", out)
			}
			childSession.Flush(childCtx, nil)
			want := baseline
			if kind == "new-child" {
				want = 2
			}
			if posts.Load() != want || live.calls != 0 {
				t.Fatalf("child creation: posts=%d want=%d live=%d", posts.Load(), want, live.calls)
			}
			if kind == "new-child" {
				if err := recovery.GenerateStructured(childCtx, child.Prompt, child.System, schema, &out); err != nil || out.Answer != "child" {
					t.Fatalf("child resume: %+v %v", out, err)
				}
				if posts.Load() != 2 {
					t.Fatal("child retried creation")
				}
				// The initial proof authorizes this exact child, not another
				// schema/prompt merely carrying the same role label.
				changed := MustSchemaOf[structuredBatchReply]()
				changed.Description = "another child contract"
				if err := recovery.GenerateStructured(childCtx, child.Prompt+"changed", child.System, changed, &out); err == nil {
					t.Fatal("initial proof authorized a different child")
				}
				childSession.Flush(childCtx, nil)
				if posts.Load() != 2 {
					t.Fatal("different child was purchased")
				}
			}
		})
	}
}
