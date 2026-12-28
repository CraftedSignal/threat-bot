package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

const (
	deferredFixtureMaxWait = time.Minute
	deferredClaimLatency   = 150 * time.Millisecond
	// The longest fixture has two pending passes and one terminal pass.
	deferredMaxStateReads = 3
)

type deferredHTTPCounts struct {
	uploads atomic.Int32
	creates atomic.Int32
	cancels atomic.Int32
	polls   atomic.Int32
}

func deferredServer(t *testing.T, api *fakeBatchAPI, intercept func(http.ResponseWriter, *http.Request) bool) (*httptest.Server, *deferredHTTPCounts) {
	t.Helper()
	counts := &deferredHTTPCounts{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/upload/"):
			counts.uploads.Add(1)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/batchPredictionJobs"):
			counts.creates.Add(1)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, ":cancel"):
			counts.cancels.Add(1)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/"+fakeJobName:
			if got := counts.polls.Add(1); got > deferredMaxStateReads {
				// Bound a broken polling loop by events, not disk/runner speed.
				// Per-pass assertions below still require each exact read count.
				t.Errorf("unexpected repeated state read: GETs=%d maximum=%d", got, deferredMaxStateReads)
				http.Error(w, "fixture state-read budget exceeded", http.StatusBadRequest)
				return
			}
		}
		if intercept != nil && intercept(w, r) {
			return
		}
		api.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, counts
}

func deferredBatch(srv *httptest.Server, store BatchJobStore) *VertexBatch {
	b := reviewTestBatch(srv, store).WithDeferredPolling()
	// State-read counts prove deferral. This timer is only a liveness backstop:
	// it also covers durable SQLite claims and local HTTP, not just polling.
	b.pollInterval = time.Millisecond
	b.maxWait = deferredFixtureMaxWait
	return b
}

func deferredSQLite(t *testing.T, path string) *storage.DB {
	t.Helper()
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func requireDeferredReference(t *testing.T, store BatchJobStore, req Request, want string) {
	t.Helper()
	ref, exists, err := store.GetBatchJob(persistentRequestKey("gemini-test", req))
	if err != nil || exists != (want != "") || ref != want {
		t.Fatalf("paid reference: got=%q exists=%v err=%v want=%q", ref, exists, err, want)
	}
}

// Reverting the early pending return causes repeated state GETs during each
// pass. Losing the ACK association buys another job after the SQLite reopen.
func TestVertexBatchDeferredPollingResumesOrdinarySQLiteJob(t *testing.T) {
	api := &fakeBatchAPI{states: []string{"JOB_STATE_RUNNING"}}
	srv, counts := deferredServer(t, api, nil)
	path := filepath.Join(t.TempDir(), "batch.db")
	db := deferredSQLite(t, path)
	live := &structuredCacheClient{response: `{"answer":"unexpected online"}`}
	reqs := []Request{
		{Prompt: "ordinary-one", System: "answer", JSON: true, Schema: MustSchemaOf[structuredBatchReply]()},
		{Prompt: "ordinary-two", System: "answer", JSON: true, Schema: MustSchemaOf[structuredBatchReply]()},
	}
	client := NewPrefetchClient(NewCachedClient(live, "gemini-test", db), deferredBatch(srv, nil), 100, quietLogger())
	for pass := 1; pass <= 2; pass++ {
		client.Prefetch(context.Background(), reqs)
		if got := counts.polls.Load(); got != int32(pass) {
			t.Fatalf("pass %d blocked polling running job: GETs=%d want=%d", pass, got, pass)
		}
		for _, req := range reqs {
			requireDeferredReference(t, db, req, fakeJobName)
			var out structuredBatchReply
			var pending *PendingBatchError
			if err := client.GenerateJSON(context.Background(), req.Prompt, req.System, &out); !errors.As(err, &pending) || out.Answer != "" {
				t.Fatalf("pending result accepted or escaped paid guard: out=%+v err=%v", out, err)
			}
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		db = deferredSQLite(t, path)
		client = NewPrefetchClient(NewCachedClient(live, "gemini-test", db), deferredBatch(srv, nil), 100, quietLogger())
	}
	api.mu.Lock()
	api.states = []string{jobSucceeded}
	api.mu.Unlock()
	client.Prefetch(context.Background(), reqs)
	for _, req := range reqs {
		requireDeferredReference(t, db, req, fakeJobName)
		var out structuredBatchReply
		if err := client.GenerateJSON(context.Background(), req.Prompt, req.System, &out); err != nil || out.Answer != req.Prompt {
			t.Fatalf("exact terminal result lost: out=%+v err=%v", out, err)
		}
		requireDeferredReference(t, db, req, "")
	}
	client.Release()
	client.Prefetch(context.Background(), reqs)
	if counts.uploads.Load() != 1 || counts.creates.Load() != 1 || counts.polls.Load() != 3 || counts.cancels.Load() != 0 || live.calls != 0 {
		t.Fatalf("paid work duplicated/cancelled: upload=%d create=%d GET=%d cancel=%d live=%d", counts.uploads.Load(), counts.creates.Load(), counts.polls.Load(), counts.cancels.Load(), live.calls)
	}
	t.Log("ordinary: two requests, one create, one GET per pending pass, exact terminal answers, zero online calls/cancels across SQLite restarts")
}

// Returning pending must retain both immutable manifests and their common paid
// job; a pending flush must not advertise progress or split the grouped create.
func TestVertexBatchDeferredPollingResumesConsolidatedStructuredSQLiteJob(t *testing.T) {
	api := &fakeBatchAPI{states: []string{"JOB_STATE_RUNNING"}}
	srv, counts := deferredServer(t, api, nil)
	path := filepath.Join(t.TempDir(), "batch.db")
	db := deferredSQLite(t, path)
	live := &structuredCacheClient{response: `{"answer":"unexpected online"}`}
	client := NewPrefetchClient(NewCachedClient(live, "gemini-test", db), deferredBatch(srv, nil), 100, quietLogger())
	reqs := []Request{
		{Prompt: "structured-one", System: "answer", JSON: true, Structured: true, Scope: "round/initial", Schema: MustSchemaOf[structuredBatchReply](), Metadata: CallMetadata{Stage: "grounding", SourceID: "one"}},
		{Prompt: "structured-two", System: "answer", JSON: true, Structured: true, Scope: "round/initial", Schema: MustSchemaOf[structuredBatchReply](), Metadata: CallMetadata{Stage: "grounding", SourceID: "two"}},
	}
	ctx, session := WithStructuredBatch(context.Background())
	var keys []string
	for _, req := range reqs {
		callCtx := WithBatchScope(WithCallMetadata(ctx, req.Metadata), req.Scope)
		var out structuredBatchReply
		var pending *PendingBatchError
		if err := client.GenerateStructured(callCtx, req.Prompt, req.System, req.Schema, &out); !errors.As(err, &pending) {
			t.Fatalf("structured request did not join session: %v", err)
		}
		keys = append(keys, persistentRequestKey("gemini-test", req))
	}
	if session.Flush(ctx, nil) {
		t.Fatal("running structured flush reported progress")
	}
	if session.Flush(ctx, nil) {
		t.Fatal("empty structured flush reported progress")
	}
	if counts.polls.Load() != 1 {
		t.Fatalf("structured flush blocked polling running job: GETs=%d want=1", counts.polls.Load())
	}
	api.mu.Lock()
	lines := strings.Count(strings.TrimSpace(string(api.uploadBody)), "\n") + 1
	api.mu.Unlock()
	if lines != 2 || counts.creates.Load() != 1 {
		t.Fatalf("structured requests were not consolidated: lines=%d creates=%d", lines, counts.creates.Load())
	}
	manifests := map[string]string{}
	for i, req := range reqs {
		requireDeferredReference(t, db, req, fakeJobName)
		raw, exists, err := db.GetLLMCache(keys[i])
		var manifest structuredBatchArtifact
		if err != nil || !exists || json.Unmarshal([]byte(raw), &manifest) != nil || manifest.Request == nil || manifest.Request.Prompt != req.Prompt || manifest.SourceID != req.Metadata.SourceID || manifest.Request.Scope != "round/initial" || manifest.Response != nil || manifest.Failure != nil {
			t.Fatalf("pending exact manifest lost: artifact=%+v exists=%v err=%v", manifest, exists, err)
		}
		manifests[keys[i]] = raw
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = deferredSQLite(t, path)
	client = NewPrefetchClient(NewCachedClient(live, "gemini-test", db), deferredBatch(srv, nil), 100, quietLogger())
	client.RecoverStructuredRequests(context.Background(), keys)
	if counts.polls.Load() != 2 {
		t.Fatalf("restart did not check common job once: GETs=%d", counts.polls.Load())
	}
	for _, key := range keys {
		raw, exists, err := db.GetLLMCache(key)
		if err != nil || !exists || raw != manifests[key] {
			t.Fatal("pending recovery replaced immutable manifest")
		}
	}
	api.mu.Lock()
	api.states = []string{jobSucceeded}
	api.mu.Unlock()
	client.RecoverStructuredRequests(context.Background(), keys)
	for i, req := range reqs {
		requireDeferredReference(t, db, req, fakeJobName)
		raw, exists, err := db.GetLLMCache(keys[i])
		var artifact structuredBatchArtifact
		if err != nil || !exists || json.Unmarshal([]byte(raw), &artifact) != nil || artifact.Response == nil || artifact.Request != nil || artifact.Model != "gemini-test" || artifact.RequestKey != keys[i] || artifact.SourceID != req.Metadata.SourceID {
			t.Fatalf("terminal artifact lost exact binding: artifact=%+v exists=%v err=%v", artifact, exists, err)
		}
		callCtx := WithBatchScope(WithCallMetadata(context.Background(), req.Metadata), req.Scope)
		var out structuredBatchReply
		if err := client.GenerateStructured(callCtx, req.Prompt, req.System, req.Schema, &out); err != nil || out.Answer != req.Prompt {
			t.Fatalf("typed terminal answer lost: out=%+v err=%v", out, err)
		}
		requireDeferredReference(t, db, req, "")
	}
	client.RecoverStructuredRequests(context.Background(), keys)
	if counts.uploads.Load() != 1 || counts.creates.Load() != 1 || counts.polls.Load() != 3 || counts.cancels.Load() != 0 || live.calls != 0 {
		t.Fatalf("structured paid work duplicated/cancelled: upload=%d create=%d GET=%d cancel=%d live=%d", counts.uploads.Load(), counts.creates.Load(), counts.polls.Load(), counts.cancels.Load(), live.calls)
	}
	t.Log("structured: two scoped manifests, one grouped create, one GET per pass, durable exact terminal artifacts, paid guards released only after typed consumption")
}

// A transient metadata/output read or parse failure cannot authorize replacing
// an acknowledged job. A later healthy pass must recover its exact answers.
func TestVertexBatchDeferredPollingReadFailuresKeepSQLiteOwnership(t *testing.T) {
	for _, fault := range []string{"job-read", "job-parse", "job-retry-after", "listing-read", "listing-parse", "object-read"} {
		t.Run(fault, func(t *testing.T) {
			api := &fakeBatchAPI{states: []string{jobSucceeded}}
			var fail atomic.Bool
			var faultReads atomic.Int32
			fail.Store(true)
			srv, counts := deferredServer(t, api, func(w http.ResponseWriter, r *http.Request) bool {
				if !fail.Load() || r.Method != http.MethodGet {
					return false
				}
				job := r.URL.Path == "/v1/"+fakeJobName
				listing := r.URL.Path == "/storage/v1/b/bkt/o"
				object := strings.HasPrefix(r.URL.Path, "/storage/v1/b/bkt/o/")
				if (job && strings.HasPrefix(fault, "job-")) || (listing && strings.HasPrefix(fault, "listing-")) || (object && fault == "object-read") {
					faultReads.Add(1)
					if strings.HasSuffix(fault, "parse") {
						fmt.Fprint(w, `{broken`)
					} else if fault == "job-retry-after" {
						w.Header().Set("Retry-After", "60")
						http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
					} else {
						http.Error(w, "temporarily unavailable", http.StatusForbidden)
					}
					return true
				}
				return false
			})
			path := filepath.Join(t.TempDir(), "batch.db")
			db := deferredSQLite(t, path)
			req := Request{Prompt: "recover-read", JSON: true}
			// Qualify the actual read failure after a real durable reservation.
			// Disk/scheduler latency must not prevent this scenario being reached.
			b := deferredBatch(srv, deferredClaimLatencyStore{DB: db, delay: deferredClaimLatency})
			answers, err := b.run(context.Background(), []Request{req})
			var pending *PendingBatchError
			var review *BatchReviewError
			if !errors.As(err, &pending) || errors.As(err, &review) || len(answers) != 0 {
				t.Fatalf("read failure did not retain retryable paid work: answers=%v err=%v", answers, err)
			}
			if faultReads.Load() != 1 || counts.polls.Load() != 1 || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("exact read failure scenario not reached once: fault_reads=%d GETs=%d err=%v", faultReads.Load(), counts.polls.Load(), err)
			}
			if fault == "job-retry-after" {
				if status, ok := HTTPStatus(err); !ok || status != http.StatusServiceUnavailable {
					t.Fatalf("deferred state check waited for retry instead of returning provider failure: %v", pending.Cause)
				}
			}
			requireDeferredReference(t, db, req, fakeJobName)
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db = deferredSQLite(t, path)
			fail.Store(false)
			answers, err = deferredBatch(srv, db).run(context.Background(), []Request{req})
			if err != nil || answers[keyOf(req)] != `{"answer": "recover-read"}` {
				t.Fatalf("healthy restart lost exact paid result: answers=%v err=%v", answers, err)
			}
			if counts.polls.Load() != 2 || faultReads.Load() != 1 {
				t.Fatalf("healthy restart repeated a state/fault read: GETs=%d fault_reads=%d", counts.polls.Load(), faultReads.Load())
			}
			requireDeferredReference(t, db, req, fakeJobName)
			if counts.creates.Load() != 1 || counts.uploads.Load() != 1 || counts.cancels.Load() != 0 {
				t.Fatal("read failure/restart duplicated or cancelled paid work")
			}
		})
	}
}

// A real SQLite reservation may finish after a race-loaded runner has paused
// the caller. Keep the reservation durable; delay only returning to the caller.
type deferredClaimLatencyStore struct {
	*storage.DB
	delay time.Duration
}

func (s deferredClaimLatencyStore) ClaimBatchJob(keys []string, intent string) (bool, error) {
	claimed, err := s.DB.ClaimBatchJob(keys, intent)
	if claimed && err == nil {
		time.Sleep(s.delay)
	}
	return claimed, err
}

func TestVertexBatchDeferredPollingAmbiguousCreateStaysHeldAcrossSQLiteRestart(t *testing.T) {
	api := &fakeBatchAPI{states: []string{"JOB_STATE_RUNNING"}, createStatus: http.StatusInternalServerError}
	srv, counts := deferredServer(t, api, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/projects/p/locations/eu/batchPredictionJobs" {
			fmt.Fprint(w, `{"batchPredictionJobs":[]}`)
			return true
		}
		return false
	})
	path := filepath.Join(t.TempDir(), "batch.db")
	db := deferredSQLite(t, path)
	req := Request{Prompt: "ambiguous-create", JSON: true, Schema: MustSchemaOf[structuredBatchReply]()}
	// Reach the ambiguous provider POST even after a delayed durable reservation.
	store := deferredClaimLatencyStore{DB: db, delay: deferredClaimLatency}
	batch := deferredBatch(srv, store)
	_, err := batch.run(context.Background(), []Request{req})
	if got := counts.creates.Load(); got != 1 {
		t.Fatalf("ambiguous create scenario not reached: creates=%d err=%v", got, err)
	}
	var pending *PendingBatchError
	if !errors.As(err, &pending) {
		t.Fatalf("ambiguous create escaped pending guard: %v", err)
	}
	if code, ok := HTTPStatus(err); !ok || code != http.StatusInternalServerError {
		t.Fatalf("ambiguous create did not retain the provider failure: %v", err)
	}
	ref, exists, err := db.GetBatchJob(persistentRequestKey("gemini-test", req))
	if err != nil || !exists || !strings.HasPrefix(ref, creationIntentPrefix) {
		t.Fatalf("ambiguous create lost exact intent: ref=%q exists=%v err=%v", ref, exists, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = deferredSQLite(t, path)
	live := &structuredCacheClient{response: `{"answer":"unexpected online"}`}
	client := NewPrefetchClient(NewCachedClient(live, "gemini-test", db), deferredBatch(srv, nil), 100, quietLogger())
	client.Prefetch(context.Background(), []Request{req})
	var out structuredBatchReply
	if err := client.GenerateJSON(context.Background(), req.Prompt, req.System, &out); !errors.As(err, &pending) {
		t.Fatalf("ambiguous restart escaped pending guard: %v", err)
	}
	requireDeferredReference(t, db, req, ref)
	if counts.uploads.Load() != 1 || counts.creates.Load() != 1 || counts.polls.Load() != 0 || counts.cancels.Load() != 0 || live.calls != 0 {
		t.Fatal("ambiguous create was replaced, cancelled or sent online")
	}
}

func TestVertexBatchDeferredPollingPreservesBlockingCompatibility(t *testing.T) {
	for _, mode := range []string{"default-durable", "deferred-without-store"} {
		t.Run(mode, func(t *testing.T) {
			api := &fakeBatchAPI{states: []string{"JOB_STATE_RUNNING", jobSucceeded}}
			srv, counts := deferredServer(t, api, nil)
			b := reviewTestBatch(srv, nil)
			if mode == "default-durable" {
				b.WithJobStore(deferredSQLite(t, filepath.Join(t.TempDir(), "batch.db")))
			} else {
				b.WithDeferredPolling()
			}
			req := Request{Prompt: "compatibility", JSON: true}
			answers, err := b.run(context.Background(), []Request{req})
			if err != nil || answers[keyOf(req)] != `{"answer": "compatibility"}` || counts.polls.Load() != 2 {
				t.Fatalf("blocking compatibility changed: answers=%v err=%v GETs=%d", answers, err, counts.polls.Load())
			}
		})
	}
}
