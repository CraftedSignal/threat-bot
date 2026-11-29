package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestPrefetchReleaseSeparatesBatchResultsFromPersistentCache(t *testing.T) {
	store := &memoryCacheStore{values: map[string]string{}}
	live := &jsonReplyClient{reply: `{"score":4}`}
	var cached boundedScore
	if err := NewCachedClient(live, "model", store).GenerateJSON(context.Background(), "cached", "", &cached); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	runner := &fakeRunner{answers: map[string]string{"used": `{"score":3}`, "unused": `{"score":5}`}}
	c := newPrefetchClient(live, runner, 10, slog.New(slog.NewJSONHandler(&logs, nil))).WithCache("model", store)
	requests := []Request{
		{Prompt: "cached", JSON: true, Schema: MustSchemaOf[boundedScore]()},
		{Prompt: "used", JSON: true, Schema: MustSchemaOf[boundedScore]()},
		{Prompt: "unused", JSON: true, Schema: MustSchemaOf[boundedScore]()},
	}
	c.Prefetch(context.Background(), requests)
	var out boundedScore
	if !c.Cached(requests[0], &out) || !c.Cached(requests[1], &out) {
		t.Fatal("expected both cached and batch results")
	}
	c.Release()
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var record map[string]any
		if json.Unmarshal([]byte(line), &record) != nil || record["msg"] != "batch prefetch released" {
			continue
		}
		if record["batch_results"] != float64(2) || record["batch_results_used"] != float64(1) || record["batch_results_unused_in_round"] != float64(1) {
			t.Fatalf("unexpected batch accounting: %v", record)
		}
		return
	}
	t.Fatal("missing batch accounting")
}

func TestPrefetchReleaseDoesNotCreditLiveFallbackToMalformedBatchResult(t *testing.T) {
	store := &memoryCacheStore{values: map[string]string{}}
	live := &jsonReplyClient{reply: `{"score":4}`}
	var logs bytes.Buffer
	runner := &fakeRunner{answers: map[string]string{"invalid": `{"score":"bad"}`}}
	c := newPrefetchClient(live, runner, 10, slog.New(slog.NewJSONHandler(&logs, nil))).WithCache("model", store)
	r := Request{Prompt: "invalid", JSON: true, Schema: MustSchemaOf[boundedScore]()}
	c.Prefetch(context.Background(), []Request{r})
	var out boundedScore
	if err := c.GenerateJSON(context.Background(), r.Prompt, "", &out); err != nil || out.Score != 4 {
		t.Fatalf("live fallback: %+v, %v", out, err)
	}
	firstHit := c.Cached(r, &out)
	secondHit := c.Cached(r, &out)
	if !firstHit || !secondHit {
		t.Fatal("live fallback was not cached")
	}
	c.Release()
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var record map[string]any
		if json.Unmarshal([]byte(line), &record) == nil && record["msg"] == "batch prefetch released" {
			if record["batch_results"] != float64(1) || record["batch_results_used"] != float64(0) || record["batch_results_unused_in_round"] != float64(1) {
				t.Fatalf("malformed batch result incorrectly credited: %v", record)
			}
			return
		}
	}
	t.Fatal("missing batch accounting")
}

func TestPrefetchReleaseCountsRepeatedBatchResultsIndependently(t *testing.T) {
	var logs bytes.Buffer
	runner := &fakeRunner{answers: map[string]string{"same": `{"score":3}`}}
	c := newPrefetchClient(&jsonReplyClient{}, runner, 10, slog.New(slog.NewJSONHandler(&logs, nil)))
	r := Request{Prompt: "same", JSON: true, Schema: MustSchemaOf[boundedScore]()}
	c.Prefetch(context.Background(), []Request{r})
	var out boundedScore
	if !c.Cached(r, &out) {
		t.Fatal("first batch result was not available")
	}
	runner.answers["same"] = `{"score":4}`
	c.Prefetch(context.Background(), []Request{r})
	c.Release()
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var record map[string]any
		if json.Unmarshal([]byte(line), &record) == nil && record["msg"] == "batch prefetch released" {
			if record["batch_results"] != float64(2) || record["batch_results_used"] != float64(1) || record["batch_results_unused_in_round"] != float64(1) {
				t.Fatalf("repeated batch results were miscounted: %v", record)
			}
			return
		}
	}
	t.Fatal("missing batch accounting")
}
