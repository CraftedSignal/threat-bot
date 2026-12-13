package llm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/paidadmission"
)

// A bypass in any client method or role would send HTTP and alter dependency
// health. Cached results remain readable outside the paid boundary.
func TestHeldAdmissionBlocksAllClientMethodsAndRoles(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, `{"candidates":[{"content":{"parts":[{"text":"{\"score\":4}"}]},"finishReason":"STOP"}]}`)
	}))
	defer server.Close()
	gate := paidadmission.New()
	monitor := NewHealthMonitor()
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	var clients []Client
	for _, role := range []string{"primary", "fast", "repair"} {
		raw := newVertexAIClientWithHTTP("p", "eu", role, &http.Client{Transport: &rewriteTransport{base: server.Client().Transport, target: server.URL}}).WithLogger(logger)
		client := WithPaidAdmission(monitor.Wrap(role, role, raw), gate)
		clients = append(clients, client)
		if _, err := client.Generate(context.Background(), "prompt", ""); !errors.Is(err, paidadmission.ErrDeferred) {
			t.Errorf("%s text admitted: %v", role, err)
		}
		out := boundedScore{Score: 2}
		if err := client.GenerateJSON(context.Background(), "prompt", "", &out); !errors.Is(err, paidadmission.ErrDeferred) || out.Score != 2 {
			t.Errorf("%s JSON admitted/mutated: %+v %v", role, out, err)
		}
		if err := client.GenerateStructured(context.Background(), "prompt", "", MustSchemaOf[boundedScore](), &out); !errors.Is(err, paidadmission.ErrDeferred) || out.Score != 2 {
			t.Errorf("%s structured admitted/mutated: %+v %v", role, out, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("held methods sent %d requests", calls.Load())
	}
	for _, m := range monitor.Status().Models {
		if !m.LastOK.IsZero() || !m.LastError.IsZero() || m.ConsecutiveErrors != 0 {
			t.Fatalf("deferral changed health: %+v", m)
		}
	}
	if strings.Contains(logs.String(), "llm usage") {
		t.Fatal("initial deferral emitted provider usage")
	}
	gate.Release()
	for _, client := range clients {
		if err := client.GenerateJSON(context.Background(), "new prompt", "", &boundedScore{}); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 3 {
		t.Fatalf("open roles did not resume: %d", calls.Load())
	}
	gate.Hold()
	for _, client := range clients {
		if _, err := client.Generate(context.Background(), "later prompt", ""); !errors.Is(err, paidadmission.ErrDeferred) {
			t.Fatal(err)
		}
	}
	if calls.Load() != 3 {
		t.Fatal("reclosed shared gate allowed a role")
	}
}

func TestClosingStopsNextInferenceRetry(t *testing.T) {
	for _, prefetch := range []bool{false, true} {
		t.Run(fmt.Sprint(prefetch), func(t *testing.T) {
			gate := paidadmission.New()
			gate.Release()
			var calls atomic.Int32
			var logs bytes.Buffer
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					gate.Hold()
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(429)
					return
				}
				fmt.Fprint(w, `{"candidates":[{"content":{"parts":[{"text":"{\"score\":4}"}]},"finishReason":"STOP"}]}`)
			}))
			defer server.Close()
			logger := slog.New(slog.NewJSONHandler(&logs, nil))
			monitor := NewHealthMonitor()
			raw := newVertexAIClientWithHTTP("p", "eu", "m", &http.Client{Transport: &rewriteTransport{base: server.Client().Transport, target: server.URL}}).WithLogger(logger)
			client := WithPaidAdmission(monitor.Wrap("primary", "m", raw), gate)
			if prefetch {
				client = newPrefetchClient(monitor.Wrap("primary", "m", raw), &fakeRunner{}, 10, quietLogger()).WithPaidAdmission(gate)
			}
			out := boundedScore{Score: 2}
			err := client.GenerateJSON(context.Background(), "retrying", "", &out)
			if !errors.Is(err, paidadmission.ErrDeferred) || calls.Load() != 1 || out.Score != 2 {
				t.Fatalf("retry after closure: calls=%d out=%+v err=%v", calls.Load(), out, err)
			}
			h := monitor.Status().Models[0]
			if !h.LastOK.IsZero() || !h.LastError.IsZero() || h.ConsecutiveErrors != 0 {
				t.Fatalf("retry deferral changed health: %+v", h)
			}
			if strings.Contains(logs.String(), "llm usage") {
				t.Fatalf("retry deferral emitted provider usage: %s", logs.String())
			}
		})
	}
}

// Existing remote output is real local HTTP; no fake of the runner's recover
// branch can satisfy this test when the branch accidentally submits new work.
func admissionBatchFixture(t *testing.T, reqs []Request, texts []string) (*VertexBatch, *combinedMemoryStore, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	api := &fakeBatchAPI{states: []string{jobSucceeded}, filesAfterJob: map[string]string{}}
	api.created.OutputConfig.GCSDestination.OutputURIPrefix = "gs://bkt/output/retained/"
	var lines []string
	store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{}}}
	for i, r := range reqs {
		store.jobs[persistentRequestKey("gemini-test", r)] = fakeJobName
		lines = append(lines, outputLine(t, r.vertexRequest(), "", texts[i]))
	}
	api.filesAfterJob["output/retained/prediction-model-1/predictions.jsonl"] = strings.Join(lines, "\n") + "\n"
	posts, gets := new(atomic.Int32), new(atomic.Int32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			gets.Add(1)
		} else {
			posts.Add(1)
		}
		api.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	batch := &VertexBatch{project: "p", location: "eu", model: "gemini-test", bucket: "bkt", pollInterval: time.Millisecond, maxWait: time.Second, logger: quietLogger(), httpClient: &http.Client{Transport: &rewriteTransport{base: server.Client().Transport, target: server.URL}}}
	batch.WithJobStore(store)
	return batch, store, posts, gets
}

func TestClosedPrefetchRecoversButNeverSubmits(t *testing.T) {
	for _, tc := range []struct {
		min, max int
		explicit bool
	}{{0, 10, false}, {1, 10, false}, {5, 10, false}, {0, 1, false}, {5, 1, true}} {
		t.Run(fmt.Sprintf("min%d-max%d-recover%v", tc.min, tc.max, tc.explicit), func(t *testing.T) {
			a := Request{Prompt: "paid-a", JSON: true, Schema: MustSchemaOf[boundedScore]()}
			b := a
			b.Prompt = "paid-b"
			fresh := a
			fresh.Prompt = "fresh"
			batch, store, posts, gets := admissionBatchFixture(t, []Request{a, b}, []string{`{"score":4}`, `{"score":3}`})
			gate := paidadmission.New()
			if tc.explicit {
				gate.Release()
			}
			batch.WithPaidAdmission(gate)
			live := &jsonReplyClient{reply: `{"score":5}`}
			c := newPrefetchClient(live, batch, tc.max, quietLogger()).WithCache("gemini-test", store).WithMinPrompts(tc.min).WithPaidAdmission(gate)
			if tc.explicit {
				c.Recover(context.Background(), []Request{a, b, fresh})
			} else {
				c.Prefetch(context.Background(), []Request{a, b, fresh})
			}
			if posts.Load() != 0 || gets.Load() < 3 {
				t.Fatalf("collect-only requests: writes=%d reads=%d", posts.Load(), gets.Load())
			}
			for _, r := range []Request{a, b} {
				var out boundedScore
				if !c.Cached(r, &out) {
					t.Fatalf("paid output not recovered: %s", r.Prompt)
				}
				if _, ok := store.values[persistentRequestKey("gemini-test", r)]; !ok {
					t.Fatal("typed answer not durable")
				}
			}
			if !tc.explicit {
				if err := c.GenerateJSON(context.Background(), fresh.Prompt, fresh.System, &boundedScore{}); !errors.Is(err, paidadmission.ErrDeferred) {
					t.Fatalf("fresh request not deferred: %v", err)
				}
			}
			if live.calls != 0 || posts.Load() != 0 {
				t.Fatal("collection bought work")
			}
		})
	}
}

func TestClosedMalformedBatchNeverFallsBackOnline(t *testing.T) {
	r := Request{Prompt: "invalid-paid", JSON: true, Schema: MustSchemaOf[boundedScore]()}
	batch, store, posts, _ := admissionBatchFixture(t, []Request{r}, []string{`{"score":99}`})
	gate := paidadmission.New()
	batch.WithPaidAdmission(gate)
	live := &jsonReplyClient{reply: `{"score":4}`}
	c := newPrefetchClient(live, batch, 10, quietLogger()).WithCache("gemini-test", store).WithPaidAdmission(gate)
	c.Recover(context.Background(), []Request{r})
	out := boundedScore{Score: 2}
	if c.Cached(r, &out) || out.Score != 2 {
		t.Fatal("invalid typed answer accepted")
	}
	if err := c.GenerateJSON(context.Background(), r.Prompt, r.System, &out); !errors.Is(err, paidadmission.ErrDeferred) || out.Score != 2 {
		t.Fatalf("invalid output fallback admitted: %+v %v", out, err)
	}
	key := persistentRequestKey("gemini-test", r)
	if store.jobs[key] != fakeJobName || len(store.values) != 0 || live.calls != 0 || posts.Load() != 0 {
		t.Fatal("invalid result lost its association or bought fallback")
	}
}

func TestRecoveryPersistsTypedAnswerBeforeAssociationRelease(t *testing.T) {
	for _, failWrite := range []bool{false, true} {
		t.Run(fmt.Sprint(failWrite), func(t *testing.T) {
			r := Request{Prompt: "typed-paid", JSON: true, Schema: MustSchemaOf[boundedScore]()}
			batch, store, posts, _ := admissionBatchFixture(t, []Request{r}, []string{`{"score":4}`})
			gate := paidadmission.New()
			batch.WithPaidAdmission(gate)
			if failWrite {
				store.putErr = errors.New("disk unavailable")
			}
			c := newPrefetchClient(&jsonReplyClient{}, batch, 10, quietLogger()).WithCache("gemini-test", store).WithPaidAdmission(gate)
			c.Recover(context.Background(), []Request{r})
			key := persistentRequestKey("gemini-test", r)
			if store.jobs[key] != fakeJobName || len(store.values) != 0 {
				t.Fatal("unvalidated text consumed association")
			}
			var out boundedScore
			if !c.Cached(r, &out) || out.Score != 4 {
				t.Fatal("valid typed answer not decoded")
			}
			_, cached := store.values[key]
			_, associated := store.jobs[key]
			if failWrite {
				if cached || !associated {
					t.Fatal("failed persistence released paid association")
				}
			} else if !cached || associated {
				t.Fatal("typed persistence did not precede association release")
			}
			if posts.Load() != 0 {
				t.Fatal("recovery submitted work")
			}
		})
	}
}

func TestHeldAdmissionCacheHitsRemainAvailable(t *testing.T) {
	gate := paidadmission.New()
	store := &memoryCacheStore{values: map[string]string{}}
	r := Request{Prompt: "cached", JSON: true, Schema: MustSchemaOf[boundedScore]()}
	store.values[persistentRequestKey("m", r)] = `{"score":4}`
	live := &jsonReplyClient{reply: `{"score":5}`}
	c := NewCachedClient(WithPaidAdmission(live, gate), "m", store, quietLogger())
	var out boundedScore
	if err := c.GenerateJSON(context.Background(), r.Prompt, r.System, &out); err != nil || out.Score != 4 || live.calls != 0 {
		t.Fatalf("held cache hit unavailable: %+v %v", out, err)
	}
}

// Preserve terminal review and unknown creation associations while collecting.
func TestClosedPrefetchPreservesHeldAndUnknownAssociations(t *testing.T) {
	for _, ref := range []string{"review:terminal_output_unavailable:" + fakeJobName, "creating:unknown-intent"} {
		t.Run(ref, func(t *testing.T) {
			r := Request{Prompt: "held", JSON: true, Schema: MustSchemaOf[boundedScore]()}
			gate := paidadmission.New()
			var posts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					posts.Add(1)
				}
				fmt.Fprint(w, `{"batchPredictionJobs":[]}`)
			}))
			defer server.Close()
			store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{persistentRequestKey("gemini-test", r): ref}}}
			batch := &VertexBatch{project: "p", location: "eu", model: "gemini-test", bucket: "bkt", pollInterval: time.Millisecond, maxWait: time.Second, logger: quietLogger(), httpClient: &http.Client{Transport: &rewriteTransport{base: server.Client().Transport, target: server.URL}}}
			batch.WithJobStore(store).WithPaidAdmission(gate)
			live := &jsonReplyClient{}
			c := newPrefetchClient(live, batch, 10, quietLogger()).WithCache("gemini-test", store).WithPaidAdmission(gate)
			c.Recover(context.Background(), []Request{r})
			if c.Cached(r, &boundedScore{}) {
				t.Fatal("held result invented")
			}
			if err := c.GenerateJSON(context.Background(), r.Prompt, r.System, &boundedScore{}); err == nil {
				t.Fatal("held association admitted inference")
			}
			got := store.jobs[persistentRequestKey("gemini-test", r)]
			if got != ref && got != "review:"+ref {
				t.Fatalf("association lost/changed: %q", got)
			}
			if posts.Load() != 0 || live.calls != 0 {
				t.Fatal("held recovery bought work")
			}
		})
	}
}

// A closure after upload or claim must never enter the non-retried paid POST.
func TestClosedPrefetchStopsAtSubmissionBoundaries(t *testing.T) {
	for _, boundary := range []string{"upload", "claim"} {
		t.Run(boundary, func(t *testing.T) {
			gate := paidadmission.New()
			gate.Release()
			var posts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/upload/") {
					if boundary == "upload" {
						gate.Hold()
					}
					fmt.Fprint(w, `{}`)
					return
				}
				posts.Add(1)
				fmt.Fprintf(w, `{"name":%q}`, fakeJobName)
			}))
			defer server.Close()
			store := &admissionClaimStore{memoryJobs: memoryJobs{jobs: map[string]string{}}, gate: gate, closeAtClaim: boundary == "claim"}
			batch := &VertexBatch{project: "p", location: "eu", model: "gemini-test", bucket: "bkt", pollInterval: time.Millisecond, maxWait: time.Second, logger: quietLogger(), httpClient: &http.Client{Transport: &rewriteTransport{base: server.Client().Transport, target: server.URL}}}
			batch.WithJobStore(store).WithPaidAdmission(gate)
			_, err := batch.submitNew(context.Background(), []Request{{Prompt: "new", JSON: true}})
			if !errors.Is(err, paidadmission.ErrDeferred) || posts.Load() != 0 || len(store.jobs) != 0 {
				t.Fatalf("closed boundary admitted/mutated: %v posts=%d jobs=%v", err, posts.Load(), store.jobs)
			}
		})
	}
}

type admissionClaimStore struct {
	memoryJobs
	gate         *paidadmission.Gate
	closeAtClaim bool
}

func (s *admissionClaimStore) ClaimBatchJob(keys []string, intent string) (bool, error) {
	if err := s.PutBatchJob(keys, intent); err != nil {
		return false, err
	}
	if s.closeAtClaim {
		s.gate.Hold()
	}
	return true, nil
}

func TestClosedPrefetchPropagatesClosureDuringCacheRead(t *testing.T) {
	gate := paidadmission.New()
	gate.Release()
	api := &fakeBatchAPI{states: []string{jobSucceeded}, createStatus: 403}
	batch, stop := newTestBatch(api, time.Millisecond, time.Second)
	defer stop()
	jobs := &memoryJobs{jobs: map[string]string{}}
	batch.WithJobStore(jobs)
	cache := &admissionClosingCache{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, gate: gate}
	c := newPrefetchClient(&jsonReplyClient{}, batch, 10, quietLogger()).WithCache("gemini-test", cache).WithPaidAdmission(gate)
	c.Prefetch(context.Background(), []Request{{Prompt: "fresh", JSON: true, Schema: MustSchemaOf[boundedScore]()}})
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.uploadBody) != 0 || len(jobs.jobs) != 0 {
		t.Fatal("closure during cache lookup admitted upload/claim/submission")
	}
}

type admissionClosingCache struct {
	memoryCacheStore
	gate *paidadmission.Gate
}

func (s *admissionClosingCache) GetLLMCache(string) (string, bool, error) {
	s.gate.Hold()
	return "", false, nil
}
