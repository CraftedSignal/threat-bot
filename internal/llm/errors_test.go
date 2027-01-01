package llm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Failure cases: work is held responsible for an outage of its provider, or a
// request that can never succeed counts as an outage and is paid for again.
func TestIsProviderFailure(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"none":              {nil, false},
		"overloaded":        {&HTTPError{StatusCode: 503}, true},
		"rate limit":        {&HTTPError{StatusCode: 429}, true},
		"model withdrawn":   {&HTTPError{StatusCode: 404}, true},
		"timeout":           {context.DeadlineExceeded, true},
		"no connection":     {fmt.Errorf("checking: %w", &RequestError{Err: errors.New("connection refused")}), true},
		"request too large": {&HTTPError{StatusCode: 400}, false},
		"unusable answer":   {&OutputError{Err: errors.New("no JSON")}, false},
		"our own check":     {errors.New("no extraction"), false},
	} {
		if got := IsProviderFailure(tc.err); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}

// Failure case: a fact check whose batch record cannot be read looks like one
// that waits for the provider, so it waits for good and nobody hears about it.
func TestUnreadableRecordOfAStructuredRequestIsTold(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	broken := errors.New("database disk image is malformed")
	store := &terminalLookupFailureStore{combinedMemoryStore: combinedMemoryStore{memoryCacheStore: memoryCacheStore{values: map[string]string{}}, memoryJobs: memoryJobs{jobs: map[string]string{}}}, err: broken}
	live := &structuredCacheClient{response: `{"answer":"online"}`}
	client := newPrefetchClient(live, reviewTestBatch(server, &store.combinedMemoryStore), 100, quietLogger()).WithCache("gemini-test", store)
	ctx, _ := WithStructuredBatch(context.Background())
	ctx = WithBatchScope(WithCallMetadata(ctx, CallMetadata{Stage: "grounding", SourceID: "first"}), "round-1")
	var out structuredBatchReply
	err := client.GenerateStructured(ctx, "prompt", "system", MustSchemaOf[structuredBatchReply](), &out)
	var pending *PendingBatchError
	var unreadable *BatchRecordError
	if !errors.As(err, &pending) || !errors.As(err, &unreadable) || !errors.Is(err, broken) || live.calls != 0 {
		t.Fatalf("calls=%d err=%v, want a pending request that names the unreadable record", live.calls, err)
	}
}
