package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// A paid batch answer exists in two places: the provider's output, which the
// provider's bucket deletes after a week, and the durable cache, once a caller
// has claimed the answer with a valid typed result. Between the two it lives in
// memory for one round. Ways a round can lose the answer or do harm while
// keeping it, written down before the code:
//
//  1. The round does not reach the item. It waits behind another item that
//     shares an identity, the round stops for a shutdown, or paid admission
//     closes. The answer is dropped at release and the next round reads the
//     provider's output again, until that output no longer exists.
//  2. The item has no extraction step in the plan (a Sigma rule item), so
//     nothing reads its quality answer during the prefetch.
//  3. Keeping an answer consumes the item: it is marked seen, gets a
//     checkpoint, or a live model call is made for it.
//  4. An answer that is not a valid result is kept anyway and later read as if
//     it were one.
//  5. An answer that is not a valid result is thrown away during the prefetch,
//     so the item's own step cannot see it and replace it.
//  6. A request whose job is still running is treated as answered.
//
// settlingPrefetchFake gives an answer the same two lifetimes as the real
// prefetch client and counts what the provider is asked for.
type settlingPrefetchFake struct {
	mu       sync.Mutex
	arrived  map[string]string // this round's answers; Release drops them
	kept     map[string]string // answers a caller claimed with a valid result
	asked    map[string]int    // provider reads per request
	running  func(llm.Request) bool
	answerTo func(llm.Request) string
	live     int
}

func newSettlingPrefetchFake() *settlingPrefetchFake {
	return &settlingPrefetchFake{
		arrived: map[string]string{}, kept: map[string]string{}, asked: map[string]int{},
		running: func(llm.Request) bool { return false },
		answerTo: func(r llm.Request) string {
			if r.System == extractionSystemPrompt {
				return `{"summary":"extracted"}`
			}
			return `{"credibility":5,"actionability":5,"novelty":5}`
		},
	}
}

func settleKey(r llm.Request) string { return r.System + "\x00" + r.Prompt }

func (f *settlingPrefetchFake) Prefetch(ctx context.Context, reqs []llm.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range reqs {
		key := settleKey(r)
		if _, ok := f.kept[key]; ok || ctx.Err() != nil {
			continue
		}
		f.asked[key]++
		if !f.running(r) {
			f.arrived[key] = f.answerTo(r)
		}
	}
}

func (f *settlingPrefetchFake) Cached(r llm.Request, out any) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := settleKey(r)
	text, ok := f.arrived[key]
	if !ok {
		text, ok = f.kept[key]
	}
	if !ok {
		return false
	}
	fresh := reflect.New(reflect.TypeOf(out).Elem())
	if json.Unmarshal([]byte(text), fresh.Interface()) != nil {
		return false
	}
	if validated, ok := fresh.Interface().(llm.ValidatedResponse); ok && validated.ValidateLLMResponse() != nil {
		return false
	}
	reflect.ValueOf(out).Elem().Set(fresh.Elem())
	f.kept[key] = text
	return true
}

func (f *settlingPrefetchFake) Release() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.arrived)
}

func (f *settlingPrefetchFake) Generate(context.Context, string, string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.live++
	return "", fmt.Errorf("unexpected live call")
}

func (f *settlingPrefetchFake) GenerateJSON(_ context.Context, prompt, system string, out any) error {
	r := llm.Request{Prompt: prompt, System: system, JSON: true}
	if f.Cached(r, out) {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.running(r) {
		return &llm.PendingBatchError{Keys: []string{settleKey(r)}}
	}
	f.live++
	return fmt.Errorf("unexpected live call")
}

func (f *settlingPrefetchFake) GenerateStructured(context.Context, string, string, *llm.Schema, any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.live++
	return fmt.Errorf("unexpected structured call")
}

func (f *settlingPrefetchFake) keeps(r llm.Request) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.kept[settleKey(r)]
	return ok
}

func settlingPipeline(t *testing.T) (*Pipeline, *settlingPrefetchFake) {
	t.Helper()
	db := mustOpenTestDB(t)
	t.Cleanup(func() { db.Close() })
	f := newSettlingPrefetchFake()
	return New(Config{DB: db, LLMClient: f, QualityThreshold: 3.5, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}), f
}

func unconsumed(t *testing.T, p *Pipeline, items ...scraper.RawItem) {
	t.Helper()
	for _, item := range items {
		seen, err := p.db.HasSeen(item.SourceID)
		if err != nil || seen {
			t.Fatalf("%s was consumed: seen=%v err=%v", item.SourceID, seen, err)
		}
		checkpoint, err := p.db.GetProcessingCheckpoint(item.SourceID)
		if err != nil || checkpoint != nil {
			t.Fatalf("%s got a checkpoint: %+v err=%v", item.SourceID, checkpoint, err)
		}
	}
}

// The production case: hundreds of CVE items of one vendor advisory share an
// identity, and each round processes them one behind the other. The items at
// the back waited more than a week while every round read their paid answers
// from the provider's output again, and then that output was deleted.
func TestPaidAnswerOfAnItemTheRoundDoesNotReachIsKept(t *testing.T) {
	p, f := settlingPipeline(t)
	first, second := batchItem("first"), batchItem("second")
	first.Title, second.Title = "CVE-2026-20001 first advisory", "CVE-2026-20001 second advisory"
	// The first item's extraction is still running at the provider, so the
	// second one, which names the same CVE, waits behind it.
	f.running = func(r llm.Request) bool {
		return r.System == extractionSystemPrompt && strings.Contains(r.Prompt, "first advisory")
	}
	items := []scraper.RawItem{first, second}
	if err := p.Process(context.Background(), items); err != nil {
		t.Fatal(err)
	}
	unconsumed(t, p, first, second)
	waiting := extractionBatchRequest(second)
	if f.asked[settleKey(waiting)] != 1 {
		t.Fatalf("the waiting item's extraction was read %d times from the provider in its first round, want 1", f.asked[settleKey(waiting)])
	}
	if !f.keeps(waiting) {
		t.Fatal("the round dropped the paid extraction answer of the item it did not reach")
	}
	if len(f.arrived) != 0 {
		t.Fatalf("the round did not release %d answers", len(f.arrived))
	}
	// The provider's output is gone by the next round: an answer it is asked
	// for again does not exist any more.
	f.answerTo = func(r llm.Request) string {
		t.Errorf("provider asked again for an answer it already delivered: %q", strings.SplitN(r.Prompt, "\n", 2)[0])
		return `{}`
	}
	if err := p.Process(context.Background(), items); err != nil {
		t.Fatal(err)
	}
	unconsumed(t, p, first, second)
	var result ExtractionResult
	if !f.Cached(waiting, &result) || result.Summary != "extracted" {
		t.Fatalf("the waiting item's answer did not outlive the provider's output: %+v", result)
	}
	if f.live != 0 {
		t.Fatalf("%d live model calls were made", f.live)
	}
}

func TestPrefetchKeepsEveryValidAnswerThatArrivedAndNothingElse(t *testing.T) {
	p, f := settlingPipeline(t)
	qualified, invalid, running := batchItem("qualified"), batchItem("invalid-extraction"), batchItem("still-running")
	sigma := batchItem("sigma-rule")
	sigma.SigmaRule = &scraper.SigmaRule{ID: "sigma"}
	valid := f.answerTo
	f.answerTo = func(r llm.Request) string {
		if r.System == extractionSystemPrompt && strings.Contains(r.Prompt, "Title: invalid-extraction\n") {
			return `{}`
		}
		return valid(r)
	}
	f.running = func(r llm.Request) bool { return strings.Contains(r.Prompt, "Title: still-running\n") }
	items := []scraper.RawItem{qualified, invalid, running, sigma}
	p.prefetchItems(context.Background(), items)

	for name, r := range map[string]llm.Request{
		"quality of an item that goes on to extraction": qualityBatchRequest(qualified),
		"extraction":                            extractionBatchRequest(qualified),
		"quality of an item without extraction": qualityBatchRequest(sigma),
		"quality before an invalid extraction":  qualityBatchRequest(invalid),
	} {
		if !f.keeps(r) {
			t.Errorf("answer not kept: %s", name)
		}
	}
	if f.keeps(extractionBatchRequest(invalid)) {
		t.Error("an extraction that is not a valid result was kept")
	}
	if _, ok := f.arrived[settleKey(extractionBatchRequest(invalid))]; !ok {
		t.Error("the invalid extraction was thrown away before its item could replace it")
	}
	if f.keeps(qualityBatchRequest(running)) || f.keeps(extractionBatchRequest(running)) {
		t.Error("a request whose job is still running was treated as answered")
	}
	if got := f.asked[settleKey(extractionBatchRequest(running))]; got != 0 {
		t.Errorf("extraction was requested %d times for an item whose quality answer has not arrived", got)
	}
	unconsumed(t, p, items...)
	if f.live != 0 {
		t.Fatalf("%d live model calls were made", f.live)
	}
}
