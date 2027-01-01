package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

// Lost output must become a durable review hold, never another inference or
// an endless series of reads of the same completed job after a restart.
func TestTerminalBatchOutputLossRequiresDurableReview(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		directory                  string
		listStatus, downloadStatus int
	}{
		{name: "missing directory"},
		{name: "malformed directory", directory: "https://example.invalid/private-output-path"},
		{name: "directory without prefix", directory: "gs://bkt"},
		{name: "empty listing", directory: "gs://bkt/private-output-path"},
		{name: "missing bucket", directory: "gs://bkt/private-output-path", listStatus: http.StatusNotFound},
		{name: "gone listing", directory: "gs://bkt/private-output-path", listStatus: http.StatusGone},
		{name: "missing object", directory: "gs://bkt/private-output-path", downloadStatus: http.StatusNotFound},
		{name: "gone object", directory: "gs://bkt/private-output-path", downloadStatus: http.StatusGone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads, writes atomic.Int32
			srv := terminalOutputServer(t, tc.directory, tc.listStatus, tc.downloadStatus, &reads, &writes)
			defer srv.Close()
			dbPath := filepath.Join(t.TempDir(), "batch.db")
			db, err := storage.Open(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			req := Request{Prompt: "private source text", System: "extract", JSON: true, Schema: MustSchemaOf[boundedScore]()}
			key := persistentRequestKey("gemini-test", req)
			if err := db.PutBatchJob([]string{key}, fakeJobName); err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			b := reviewTestBatch(srv, db)
			b.logger = slog.New(slog.NewJSONHandler(&logs, nil))
			answers, err := b.run(context.Background(), []Request{req})
			var review *BatchReviewError
			var pending *PendingBatchError
			if !errors.As(err, &review) || !errors.As(err, &pending) || review.Reason != "terminal_output_unavailable" || len(answers) != 0 {
				t.Fatalf("lost completed output was not held for review: answers=%v err=%v", answers, err)
			}
			wantRef := "review:terminal_output_unavailable:" + fakeJobName
			if ref, ok, err := db.GetBatchJob(key); err != nil || !ok || ref != wantRef {
				t.Fatalf("paid-job evidence not preserved: ref=%q exists=%v err=%v", ref, ok, err)
			}
			beforeRestart := reads.Load()
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db, err = storage.Open(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			restarted := reviewTestBatch(srv, db)
			_, err = restarted.run(context.Background(), []Request{req})
			if !errors.As(err, &review) || review.Reason != "terminal_output_unavailable" {
				t.Fatalf("review reason did not survive restart: %v", err)
			}
			live := &jsonReplyClient{reply: `{"score":4}`}
			client := newPrefetchClient(live, restarted, 10, quietLogger()).WithCache("gemini-test", db)
			var result boundedScore
			err = client.GenerateJSON(context.Background(), req.Prompt, req.System, &result)
			if !errors.As(err, &review) || review.Reason != "terminal_output_unavailable" || live.calls != 0 || writes.Load() != 0 || reads.Load() != beforeRestart {
				t.Fatalf("review triggered automatic remote work: err=%v live=%d writes=%d reads=%d/%d", err, live.calls, writes.Load(), reads.Load(), beforeRestart)
			}
			if strings.Contains(logs.String(), req.Prompt) || strings.Contains(logs.String(), "private-output-path") || strings.Contains(logs.String(), "provider-secret-body") {
				t.Fatalf("review diagnostics exposed private data: %s", logs.String())
			}
			var diagnostic map[string]any
			decoder := json.NewDecoder(&logs)
			for decoder.More() {
				var entry map[string]any
				if err := decoder.Decode(&entry); err != nil {
					t.Fatal(err)
				}
				if entry["reason"] == "terminal_output_unavailable" {
					diagnostic = entry
				}
			}
			if diagnostic["level"] != "ERROR" || diagnostic["state"] != "JOB_STATE_SUCCEEDED" || diagnostic["job"] != fakeJobName {
				t.Fatalf("terminal failure diagnostics missing: %v", diagnostic)
			}
			if age, ok := diagnostic["job_age_seconds"].(float64); !ok || age < 14*24*60*60 {
				t.Fatalf("job age missing: %v", diagnostic)
			}
			if status := tc.listStatus + tc.downloadStatus; status != 0 && diagnostic["http_status"] != float64(status) {
				t.Fatalf("bounded HTTP status missing: %v", diagnostic)
			}
		})
	}
}

func terminalOutputServer(t *testing.T, directory string, listStatus, downloadStatus int, reads, writes *atomic.Int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes.Add(1)
			http.Error(w, "unexpected mutation", http.StatusBadRequest)
			return
		}
		reads.Add(1)
		switch {
		case r.URL.Path == "/v1/"+fakeJobName:
			job := map[string]any{"name": fakeJobName, "state": "JOB_STATE_SUCCEEDED", "createTime": time.Now().Add(-15 * 24 * time.Hour).UTC().Format(time.RFC3339)}
			if directory != "" {
				job["outputInfo"] = map[string]string{"gcsOutputDirectory": directory}
			}
			_ = json.NewEncoder(w).Encode(job)
		case r.URL.Path == "/storage/v1/b/bkt/o":
			if listStatus != 0 {
				http.Error(w, "provider-secret-body", listStatus)
			} else if downloadStatus == 0 {
				_, _ = fmt.Fprint(w, `{}`)
			} else {
				_, _ = fmt.Fprint(w, `{"items":[{"name":"private-output-path/predictions.jsonl"}]}`)
			}
		case strings.HasPrefix(r.URL.Path, "/storage/v1/b/bkt/o/"):
			http.Error(w, "provider-secret-body", downloadStatus)
		default:
			t.Errorf("unexpected read %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
}

func TestTerminalBatchOutputReadFailureRemainsRetryable(t *testing.T) {
	var reads, writes atomic.Int32
	srv := terminalOutputServer(t, "gs://bkt/private-output-path", 0, http.StatusForbidden, &reads, &writes)
	defer srv.Close()
	req := Request{Prompt: "retry permission failure", JSON: true}
	key := persistentRequestKey("gemini-test", req)
	store := &memoryJobs{jobs: map[string]string{key: fakeJobName}}
	b := reviewTestBatch(srv, store)
	for range 2 {
		_, err := b.run(context.Background(), []Request{req})
		var pending *PendingBatchError
		var review *BatchReviewError
		status, ok := HTTPStatus(err)
		if !errors.As(err, &pending) || errors.As(err, &review) || !ok || status != http.StatusForbidden || store.jobs[key] != fakeJobName {
			t.Fatalf("read failure silently lost or incorrectly held as output loss: ref=%q err=%v", store.jobs[key], err)
		}
	}
	if reads.Load() != 6 || writes.Load() != 0 {
		t.Fatalf("read failure was not retried safely: reads=%d writes=%d", reads.Load(), writes.Load())
	}
}

func TestTerminalBatchUnansweredRecordsHoldOnlyMissingKeysAfterRestart(t *testing.T) {
	good := Request{Prompt: "returned answer", JSON: true, Schema: MustSchemaOf[boundedScore]()}
	missing := Request{Prompt: "missing paid answer", JSON: true, Schema: MustSchemaOf[boundedScore]()}
	for _, tc := range []struct {
		name, output          string
		omit, lost, lostFirst bool
	}{
		{name: "empty file"},
		{name: "malformed record", output: "{not-json"},
		{name: "unmatched record", output: echoedLineWithReason(Request{Prompt: "unrelated", JSON: true}.vertexRequest(), `{"score":4}`, "STOP")},
		{name: "non-STOP record", output: echoedLineWithReason(missing.vertexRequest(), `{"score":4}`, "MAX_TOKENS")},
		{name: "failed request", output: echoedLine(missing.vertexRequest(), "invalid argument", "")},
		{name: "missing shard", omit: true},
		{name: "listed shard deleted", lost: true},
		{name: "deleted shard before returned answer", lost: true, lostFirst: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const prefix = "output/existing/prediction-model-1/"
			api := &fakeBatchAPI{states: []string{jobPartiallySucceeded}, filesAfterJob: map[string]string{prefix + "01-returned.jsonl": echoedLineWithReason(good.vertexRequest(), `{"score":4}`, "STOP")}}
			api.created.OutputConfig.GCSDestination.OutputURIPrefix = "gs://bkt/output/existing"
			missingObject := "02-missing.jsonl"
			if tc.lostFirst {
				missingObject = "00-missing.jsonl"
			}
			if !tc.omit {
				api.filesAfterJob[prefix+missingObject] = tc.output
			}
			var reads, writes atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					writes.Add(1)
				} else {
					reads.Add(1)
				}
				if tc.lost && strings.HasSuffix(r.URL.Path, missingObject) {
					http.Error(w, "provider-secret-body", http.StatusNotFound)
					return
				}
				api.ServeHTTP(w, r)
			}))
			defer srv.Close()
			dbPath := filepath.Join(t.TempDir(), "batch.db")
			db, err := storage.Open(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			goodKey, missingKey := persistentRequestKey("gemini-test", good), persistentRequestKey("gemini-test", missing)
			if err := db.PutBatchJob([]string{goodKey, missingKey}, fakeJobName); err != nil {
				t.Fatal(err)
			}
			if err := db.PutBatchJob([]string{"unrelated-key"}, "creating:unrelated"); err != nil {
				t.Fatal(err)
			}
			answers, err := reviewTestBatch(srv, db).run(context.Background(), []Request{good, missing})
			var review *BatchReviewError
			if !errors.As(err, &review) || review.Reason != "terminal_output_unavailable" || len(answers) != 1 || answers[keyOf(good)] != `{"score":4}` {
				t.Fatalf("partial output lost returned answer or missing-key hold: answers=%v err=%v", answers, err)
			}
			for key, wantRef := range map[string]string{goodKey: fakeJobName, missingKey: "review:terminal_output_unavailable:" + fakeJobName, "unrelated-key": "creating:unrelated"} {
				if ref, ok, err := db.GetBatchJob(key); err != nil || !ok || ref != wantRef {
					t.Fatalf("incorrect paid association: ref=%q want=%q exists=%v err=%v", ref, wantRef, ok, err)
				}
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db, err = storage.Open(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			beforeRestart := reads.Load()
			_, err = reviewTestBatch(srv, db).run(context.Background(), []Request{missing})
			if !errors.As(err, &review) || review.Reason != "terminal_output_unavailable" || reads.Load() != beforeRestart || writes.Load() != 0 {
				t.Fatalf("unanswered key resumed remote work after restart: err=%v reads=%d/%d writes=%d", err, reads.Load(), beforeRestart, writes.Load())
			}
		})
	}
}

func TestMissingBatchJobIsNotClassifiedAsTerminalOutputLoss(t *testing.T) {
	req := Request{Prompt: "remote state unknown", JSON: true}
	key := persistentRequestKey("gemini-test", req)
	store := &memoryJobs{jobs: map[string]string{key: fakeJobName}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/"+fakeJobName {
			t.Errorf("unexpected provider access: %s %s", r.Method, r.URL.Path)
		}
		http.Error(w, "provider-secret-body", http.StatusNotFound)
	}))
	defer srv.Close()
	_, err := reviewTestBatch(srv, store).run(context.Background(), []Request{req})
	var pending *PendingBatchError
	var review *BatchReviewError
	if !errors.As(err, &pending) || errors.As(err, &review) || store.jobs[key] != fakeJobName {
		t.Fatalf("unknown remote state was mistaken for confirmed output loss: ref=%q err=%v", store.jobs[key], err)
	}
}

func TestTerminalOutputReviewBlocksLiveRetryOfInvalidCachedAnswer(t *testing.T) {
	for _, stalePending := range []bool{false, true} {
		t.Run(fmt.Sprint("stale_pending=", stalePending), func(t *testing.T) {
			req := Request{Prompt: "held paid result", JSON: true, Schema: MustSchemaOf[boundedScore]()}
			key := persistentRequestKey("gemini-test", req)
			ref := "review:terminal_output_unavailable:" + fakeJobName
			store := &combinedMemoryStore{
				memoryCacheStore: memoryCacheStore{values: map[string]string{key: `{"score":99}`}},
				memoryJobs:       memoryJobs{jobs: map[string]string{key: ref}},
			}
			live := &jsonReplyClient{reply: `{"score":4}`}
			client := newPrefetchClient(live, &fakeRunner{}, 10, quietLogger()).WithCache("gemini-test", store)
			if stalePending {
				client.pending[requestKey(req.vertexRequest())] = pendingRequests([]Request{req}, context.DeadlineExceeded)
			}
			client.Prefetch(context.Background(), []Request{req})
			result := boundedScore{Score: 2}
			err := client.GenerateJSON(context.Background(), req.Prompt, req.System, &result)
			var review *BatchReviewError
			if !errors.As(err, &review) || review.Reason != "terminal_output_unavailable" || live.calls != 0 || result.Score != 2 || store.jobs[key] != ref {
				t.Fatalf("invalid cache bypassed review/payment guard: result=%+v calls=%d ref=%q err=%v", result, live.calls, store.jobs[key], err)
			}
		})
	}
}

func TestInvalidPersistedAnswerDoesNotProvePaidJobCompleted(t *testing.T) {
	for _, ref := range []string{fakeJobName, "creating:20261205-000000-unknown"} {
		t.Run(ref, func(t *testing.T) {
			req := Request{Prompt: "cached artifact with unproven completion", JSON: true, Schema: MustSchemaOf[boundedScore]()}
			key := persistentRequestKey("gemini-test", req)
			store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{key: `{"score":99}`}}, memoryJobs: memoryJobs{jobs: map[string]string{key: ref}}}
			live := &jsonReplyClient{reply: `{"score":4}`}
			client := newPrefetchClient(live, &fakeRunner{}, 10, quietLogger()).WithCache("gemini-test", store)
			client.Prefetch(context.Background(), []Request{req})
			var score boundedScore
			err := client.GenerateJSON(context.Background(), req.Prompt, "", &score)
			var pending *PendingBatchError
			if !errors.As(err, &pending) || live.calls != 0 || store.jobs[key] != ref {
				t.Fatalf("cached artifact authorized duplicate inference: calls=%d ref=%q err=%v", live.calls, store.jobs[key], err)
			}
		})
	}
}

func TestMalformedCompletedAnswerCannotHideReviewBehindStoreFailure(t *testing.T) {
	req := Request{Prompt: "completed answer with unavailable durable state", JSON: true, Schema: MustSchemaOf[boundedScore]()}
	storeErr := errors.New("private-db-error")
	store := &terminalLookupFailureStore{combinedMemoryStore: combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{persistentRequestKey("gemini-test", req): "review:terminal_output_unavailable:" + fakeJobName}}}, err: storeErr}
	live := &jsonReplyClient{reply: `{"score":4}`}
	var logs bytes.Buffer
	client := newPrefetchClient(live, &fakeRunner{answers: map[string]string{req.Prompt: `{"score":99}`}}, 10, slog.New(slog.NewJSONHandler(&logs, nil))).WithCache("gemini-test", store)
	client.Prefetch(context.Background(), []Request{req})
	var score boundedScore
	err := client.GenerateJSON(context.Background(), req.Prompt, "", &score)
	var pending *PendingBatchError
	var unreadable *BatchRecordError
	if !errors.As(err, &pending) || !errors.Is(err, storeErr) || !errors.As(err, &unreadable) || live.calls != 0 {
		t.Fatalf("unknown durable hold bought a live call: calls=%d err=%v", live.calls, err)
	}
	if !strings.Contains(logs.String(), `"level":"WARN","msg":"batch state lookup failed; inference blocked"`) || strings.Contains(logs.String(), "private-db-error") || strings.Contains(logs.String(), req.Prompt) {
		t.Fatalf("store-read failure diagnostics missing or unsafe: %s", logs.String())
	}
}

type terminalLookupFailureStore struct {
	combinedMemoryStore
	err error
}

func (s *terminalLookupFailureStore) GetBatchJob(string) (string, bool, error) {
	return "", false, s.err
}

func TestMalformedAnswerFromKnownCompletedBatchCanStillRetryLive(t *testing.T) {
	api := &fakeBatchAPI{states: []string{jobSucceeded}}
	b, stop := newTestBatch(api, time.Millisecond, time.Second)
	defer stop()
	store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{}}}
	b.WithJobStore(store)
	req := Request{Prompt: "known completed but invalid answer", JSON: true, Schema: MustSchemaOf[boundedScore]()}
	live := &jsonReplyClient{reply: `{"score":4}`}
	client := newPrefetchClient(live, b, 10, quietLogger()).WithCache("gemini-test", store)
	client.Prefetch(context.Background(), []Request{req})
	var score boundedScore
	if err := client.GenerateJSON(context.Background(), req.Prompt, "", &score); err != nil || score.Score != 4 || live.calls != 1 {
		t.Fatalf("known completed-answer fallback regressed: score=%+v calls=%d err=%v", score, live.calls, err)
	}
}

func TestTerminalOutputReviewReconciliationPreservesOriginalOwnership(t *testing.T) {
	ref := "review:terminal_output_unavailable:" + fakeJobName
	store := &memoryJobs{jobs: map[string]string{"request": ref}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected remote mutation: %s", r.Method)
		}
		_, _ = fmt.Fprintf(w, `{"name":%q,"state":"JOB_STATE_SUCCEEDED"}`, strings.TrimPrefix(r.URL.Path, "/v1/"))
	}))
	defer srv.Close()
	b := reviewTestBatch(srv, store)
	if err := b.ReconcileBatchJob(context.Background(), []string{"request"}, ref, "projects/123/locations/eu/batchPredictionJobs/99"); err == nil || store.jobs["request"] != ref {
		t.Fatal("terminal review attached an unrelated paid job")
	}
	if err := b.ReconcileBatchJob(context.Background(), []string{"request"}, ref, fakeJobName); err != nil || store.jobs["request"] != fakeJobName {
		t.Fatalf("review lost its original job identity: ref=%q err=%v", store.jobs["request"], err)
	}
}

func TestTerminalOutputReviewNeverOverwritesChangedReference(t *testing.T) {
	for _, failWrite := range []bool{false, true} {
		t.Run(fmt.Sprint("write_failure=", failWrite), func(t *testing.T) {
			var reads, writes atomic.Int32
			srv := terminalOutputServer(t, "gs://bkt/private-output-path", 0, 0, &reads, &writes)
			defer srv.Close()
			req := Request{Prompt: "paid work", JSON: true}
			key := persistentRequestKey("gemini-test", req)
			store := &terminalReviewStore{memoryJobs: memoryJobs{jobs: map[string]string{key: fakeJobName}}, failWrite: failWrite}
			b := reviewTestBatch(srv, store)
			var logs bytes.Buffer
			b.logger = slog.New(slog.NewJSONHandler(&logs, nil))
			_, err := b.run(context.Background(), []Request{req})
			var pending *PendingBatchError
			if !errors.As(err, &pending) || writes.Load() != 0 {
				t.Fatalf("failed review lost duplicate-inference block: %v", err)
			}
			if failWrite {
				var review *BatchReviewError
				if !errors.As(err, &review) || review.Reason != "review_state_persistence_failed" || store.jobs[key] != fakeJobName || !strings.Contains(logs.String(), `"level":"ERROR"`) {
					t.Fatalf("failed durable hold lost evidence or visibility: ref=%q err=%v logs=%s", store.jobs[key], err, logs.String())
				}
			} else if store.jobs[key] != "abandoned:"+fakeJobName || !errors.Is(err, ErrBatchJobReferenceChanged) {
				t.Fatalf("delayed output loss overwrote operator decision: ref=%q err=%v", store.jobs[key], err)
			}
			if strings.Contains(logs.String(), "private-db-error") {
				t.Fatalf("review failure exposed storage diagnostics: %s", logs.String())
			}
		})
	}
}

type terminalReviewStore struct {
	memoryJobs
	failWrite bool
}

func (s *terminalReviewStore) CompareAndSwapBatchJob(keys []string, expected, replacement string) (bool, error) {
	if s.failWrite {
		return false, errors.New("private-db-error")
	}
	// An operator wins after the initial read but before review persistence.
	for _, key := range keys {
		s.jobs[key] = "abandoned:" + expected
	}
	return s.memoryJobs.CompareAndSwapBatchJob(keys, expected, replacement)
}
