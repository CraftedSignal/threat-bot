package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"testing"
	"time"
)

// reviewHoldLogLevels returns the level of every log line about the hold.
func reviewHoldLogLevels(t *testing.T, logs *bytes.Buffer, reference string) []string {
	t.Helper()
	var levels []string
	decoder := json.NewDecoder(logs)
	for decoder.More() {
		var entry map[string]any
		if err := decoder.Decode(&entry); err != nil {
			t.Fatal(err)
		}
		if entry["reference"] == reference {
			levels = append(levels, entry["level"].(string))
		}
	}
	return levels
}

// A review hold is durable and was reported when it was created. The service
// revisits the blocked item every few minutes; repeating the error on each
// visit kept an alert open that no operator action could close.
func TestBlockedBatchReviewIsReportedAsAnErrorOnce(t *testing.T) {
	req := Request{Prompt: "held paid result", JSON: true, Schema: MustSchemaOf[boundedScore]()}
	ref := "review:terminal_output_unavailable:" + fakeJobName
	var logs bytes.Buffer
	client := newPrefetchClient(&jsonReplyClient{reply: `{"score":4}`}, &fakeRunner{err: reviewRequests([]Request{req}, ref, "review_required")}, 10, slog.New(slog.NewJSONHandler(&logs, nil)))
	for range 3 {
		client.Prefetch(context.Background(), []Request{req})
	}
	if got := reviewHoldLogLevels(t, &logs, ref); !reflect.DeepEqual(got, []string{"ERROR", "INFO", "INFO"}) {
		t.Fatalf("hold reported at %v, want one error and then information", got)
	}
}

// An operator who abandoned the work has made the decision the hold asked for.
func TestAbandonedBatchWorkIsNotReportedAsAnError(t *testing.T) {
	req := Request{Prompt: "abandoned paid result", JSON: true, Schema: MustSchemaOf[boundedScore]()}
	ref := "abandoned:review:terminal_output_unavailable:" + fakeJobName
	var logs bytes.Buffer
	client := newPrefetchClient(&jsonReplyClient{reply: `{"score":4}`}, &fakeRunner{err: reviewRequests([]Request{req}, ref, "abandoned")}, 10, slog.New(slog.NewJSONHandler(&logs, nil)))
	for range 2 {
		client.Prefetch(context.Background(), []Request{req})
	}
	if got := reviewHoldLogLevels(t, &logs, ref); !reflect.DeepEqual(got, []string{"INFO", "INFO"}) {
		t.Fatalf("abandoned work reported at %v, want information only", got)
	}
}

// reviewHoldLogs returns the level and request count logged for a hold.
func reviewHoldLogs(t *testing.T, raw string, reference string) (levels []string, requests []float64) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	for decoder.More() {
		var entry map[string]any
		if err := decoder.Decode(&entry); err != nil {
			t.Fatal(err)
		}
		if entry["reference"] == reference {
			levels = append(levels, entry["level"].(string))
			requests = append(requests, entry["requests"].(float64))
		}
	}
	return levels, requests
}

// A round joins the errors of all of its jobs, so one error can carry several
// holds. Each is reported for itself: an abandoned request in the same round
// must not hide a hold that still waits for the operator.
func TestEveryReviewHoldOfARoundIsReported(t *testing.T) {
	abandoned := Request{Prompt: "abandoned paid result", JSON: true, Schema: MustSchemaOf[boundedScore]()}
	held := Request{Prompt: "held paid result", JSON: true, Schema: MustSchemaOf[boundedScore]()}
	running := Request{Prompt: "result of a running job", JSON: true, Schema: MustSchemaOf[boundedScore]()}
	heldRef := "review:terminal_output_unavailable:" + fakeJobName
	abandonedRef := "abandoned:" + heldRef + "7"
	// The error of a round as runRecoverable builds it.
	round := &PendingBatchError{Keys: []string{keyOf(abandoned), keyOf(held), keyOf(running)}, Cause: errors.Join(
		reviewRequests([]Request{abandoned}, abandonedRef, "abandoned"),
		reviewRequests([]Request{held}, heldRef, "review_required"),
		pendingRequests([]Request{running}, context.DeadlineExceeded),
	)}
	var logs bytes.Buffer
	client := newPrefetchClient(&jsonReplyClient{reply: `{"score":4}`}, &fakeRunner{err: round}, 10, slog.New(slog.NewJSONHandler(&logs, nil)))
	client.Prefetch(context.Background(), []Request{abandoned, held, running})
	raw := logs.String()
	if levels, requests := reviewHoldLogs(t, raw, heldRef); !reflect.DeepEqual(levels, []string{"ERROR"}) || !reflect.DeepEqual(requests, []float64{1}) {
		t.Fatalf("hold awaiting review reported at %v for %v requests, want one error for its one request: %s", levels, requests, raw)
	}
	if levels, requests := reviewHoldLogs(t, raw, abandonedRef); !reflect.DeepEqual(levels, []string{"INFO"}) || !reflect.DeepEqual(requests, []float64{1}) {
		t.Fatalf("abandoned work reported at %v for %v requests, want information for its one request: %s", levels, requests, raw)
	}
}

// A prefetch round keeps one pending error for all of its requests, and its
// cause carries every hold of the round. A request that only waits for a
// running job returns that shared error; the abandonment inside it belongs to
// another request.
func TestAbandonmentBelongsOnlyToItsOwnRequest(t *testing.T) {
	const model = "gemini-test"
	store := &combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{}}}
	abandoned := Request{Prompt: "abandoned paid result", JSON: true, Schema: MustSchemaOf[boundedScore]()}
	running := Request{Prompt: "result of a running job", JSON: true, Schema: MustSchemaOf[boundedScore]()}
	abandonedRef := "abandoned:review:terminal_output_unavailable:" + fakeJobName
	store.jobs[persistentRequestKey(model, abandoned)] = abandonedRef
	// The real batch runner builds the round's error: the abandoned request is
	// held, and the other one is submitted to a job that keeps running.
	batch, stop := newTestBatch(&fakeBatchAPI{states: []string{"JOB_STATE_RUNNING"}}, time.Millisecond, 50*time.Millisecond)
	defer stop()
	batch.WithJobStore(store)
	live := &jsonReplyClient{reply: `{"score":4}`}
	client := newPrefetchClient(live, batch, 10, quietLogger()).WithCache(model, store)
	client.Prefetch(context.Background(), []Request{abandoned, running})
	if ref := store.jobs[persistentRequestKey(model, running)]; BatchJobReferenceState(ref) != "remote" {
		t.Fatalf("second request was not submitted to a job: %q", ref)
	}

	err := client.GenerateJSON(context.Background(), abandoned.Prompt, "", &boundedScore{})
	if review, ok := AbandonedBatchWork(err); !ok || review.Reference != abandonedRef {
		t.Fatalf("abandoned request not reported as abandoned: %v", err)
	}
	err = client.GenerateJSON(context.Background(), running.Prompt, "", &boundedScore{})
	var pending *PendingBatchError
	var review *BatchReviewError
	if !errors.As(err, &pending) || !errors.As(err, &review) || live.calls != 0 {
		t.Fatalf("request waiting for a running job does not carry the round's shared error: err=%v live=%d", err, live.calls)
	}
	if _, ok := AbandonedBatchWork(err); ok {
		t.Fatalf("request waiting for a running job reported as abandoned: %v", err)
	}
	// Work that waits for review is not abandoned either.
	held := reviewRequests([]Request{running}, "review:terminal_output_unavailable:"+fakeJobName, "review_required")
	if _, ok := AbandonedBatchWork(held); ok {
		t.Fatal("work awaiting review reported as abandoned")
	}
}
