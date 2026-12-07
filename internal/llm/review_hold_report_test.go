package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"reflect"
	"testing"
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
