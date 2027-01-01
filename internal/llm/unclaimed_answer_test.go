package llm

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"testing"
)

// A round asks for the answers of the items it plans to work on. An item that
// takes another path later can need an answer that was bought for it earlier and
// that no plan asks for again: one detection rule had its extraction bought
// while it looked like an addition to a draft, was then written as a brief of
// its own, and needed the extraction a day later. The caller was told to wait
// for the job, and nobody ever looked at the job.
//
// Without the lookup in GenerateJSON the first call below waits forever.
func TestGenerateJSONCollectsAnswerThatNoPrefetchAskedFor(t *testing.T) {
	api := &fakeBatchAPI{states: []string{"JOB_STATE_RUNNING"}}
	srv, counts := deferredServer(t, api, nil)
	db := deferredSQLite(t, filepath.Join(t.TempDir(), "batch.db"))
	live := &structuredCacheClient{response: `{"answer":"unexpected online"}`}
	newClient := func() *PrefetchClient {
		return NewPrefetchClient(NewCachedClient(live, "gemini-test", db), deferredBatch(srv, nil), 100, quietLogger())
	}
	req := Request{Prompt: "bought-earlier", System: "answer", JSON: true, Schema: MustSchemaOf[structuredBatchReply]()}
	newClient().Prefetch(context.Background(), []Request{req})
	requireDeferredReference(t, db, req, fakeJobName)
	if counts.creates.Load() != 1 || counts.polls.Load() != 1 {
		t.Fatalf("fixture: creates=%d polls=%d", counts.creates.Load(), counts.polls.Load())
	}

	// A later round does not plan this request. While the job runs, the caller
	// waits, and asking twice in a round reads the job's state once.
	client := newClient()
	for range 2 {
		var out structuredBatchReply
		var pending *PendingBatchError
		if err := client.GenerateJSON(context.Background(), req.Prompt, req.System, &out); !errors.As(err, &pending) || out.Answer != "" {
			t.Fatalf("running job was not waited for: out=%+v err=%v", out, err)
		}
	}
	if counts.polls.Load() != 2 {
		t.Fatalf("state reads of a running job in one round: got=%d want=1", counts.polls.Load()-1)
	}
	client.Release()

	api.mu.Lock()
	api.states = []string{jobSucceeded}
	api.mu.Unlock()
	var out structuredBatchReply
	if err := client.GenerateJSON(context.Background(), req.Prompt, req.System, &out); err != nil || out.Answer != req.Prompt {
		t.Fatalf("finished answer was not collected: out=%+v err=%v", out, err)
	}
	requireDeferredReference(t, db, req, "")
	if counts.creates.Load() != 1 || live.calls != 0 {
		t.Fatalf("the answer was bought again: creates=%d live=%d", counts.creates.Load(), live.calls)
	}
}

// A job that an operator has to look at is left alone. The hold was reported as
// an error where it was found; a caller that runs into it later must not report
// it once more.
func TestGenerateJSONLeavesHeldJobsAlone(t *testing.T) {
	for _, reference := range []string{batchReviewPrefix + "terminal_output_unavailable:" + fakeJobName, "abandoned:" + fakeJobName} {
		api := &fakeBatchAPI{states: []string{jobSucceeded}}
		srv, counts := deferredServer(t, api, nil)
		db := deferredSQLite(t, filepath.Join(t.TempDir(), "batch.db"))
		live := &structuredCacheClient{response: `{"answer":"unexpected online"}`}
		var logs bytes.Buffer
		client := NewPrefetchClient(NewCachedClient(live, "gemini-test", db), deferredBatch(srv, nil), 100, slog.New(slog.NewJSONHandler(&logs, nil)))
		req := Request{Prompt: "held", System: "answer", JSON: true, Schema: MustSchemaOf[structuredBatchReply]()}
		if err := db.PutBatchJob([]string{persistentRequestKey("gemini-test", req)}, reference); err != nil {
			t.Fatal(err)
		}
		var out structuredBatchReply
		var review *BatchReviewError
		if err := client.GenerateJSON(context.Background(), req.Prompt, req.System, &out); !errors.As(err, &review) {
			t.Fatalf("%s: hold was not returned: %v", reference, err)
		}
		if counts.polls.Load() != 0 || live.calls != 0 {
			t.Fatalf("%s: polls=%d live=%d", reference, counts.polls.Load(), live.calls)
		}
		if levels := reviewHoldLogLevels(t, &logs, reference); len(levels) != 0 {
			t.Fatalf("%s: a caller reported the hold again at %v", reference, levels)
		}
		requireDeferredReference(t, db, req, reference)
	}
}
