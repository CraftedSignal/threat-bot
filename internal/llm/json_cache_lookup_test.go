package llm

import (
	"context"
	"errors"
	"testing"
)

type cacheLookupResult struct {
	Score int `json:"score"`
}

type cacheLookupValidated struct {
	Score int `json:"score"`
}

func (v *cacheLookupValidated) ValidateLLMResponse() error {
	if v.Score < 1 {
		return errors.New("score must be positive")
	}
	return nil
}

type cancellingLookupStore struct{ cancel context.CancelFunc }

func (s cancellingLookupStore) GetLLMCache(string) (string, bool, error) {
	s.cancel()
	return `{"score":4}`, true, nil
}
func (cancellingLookupStore) PutLLMCache(string, string) error { return nil }

func TestLookupCachedJSONDistinguishesHitMissFailureAndNeverCallsProvider(t *testing.T) {
	ctx := context.Background()
	provider := &cacheTestClient{response: `{"score":4}`}
	store := &memoryCacheStore{values: map[string]string{}}
	cached := NewCachedClient(provider, "model-a", store)
	wrapped := newPrefetchClient(cached, &fakeRunner{}, 32, quietLogger())
	reader := JSONCacheLookup(wrapped)
	out := cacheLookupResult{Score: 9}
	if hit, err := reader.LookupCachedJSON(ctx, "prompt", "system", &out); hit || err != nil || out.Score != 9 || provider.calls != 0 {
		t.Fatalf("miss: hit=%v err=%v out=%+v calls=%d", hit, err, out, provider.calls)
	}
	if err := cached.GenerateJSON(ctx, "prompt", "system", &out); err != nil {
		t.Fatal(err)
	}
	out = cacheLookupResult{}
	if hit, err := reader.LookupCachedJSON(ctx, "prompt", "system", &out); !hit || err != nil || out.Score != 4 || provider.calls != 1 {
		t.Fatalf("hit: hit=%v err=%v out=%+v calls=%d", hit, err, out, provider.calls)
	}
	for key := range store.values {
		store.values[key] = `{"score":"invalid"}`
	}
	out = cacheLookupResult{Score: 9}
	if hit, err := reader.LookupCachedJSON(ctx, "prompt", "system", &out); hit || !errors.Is(err, ErrJSONCacheInvalid) || out.Score != 9 || provider.calls != 1 {
		t.Fatalf("invalid: hit=%v err=%v out=%+v calls=%d", hit, err, out, provider.calls)
	}
	broken := NewCachedClient(provider, "model-a", unavailableCache{}).(JSONCacheLookup)
	if hit, err := broken.LookupCachedJSON(ctx, "prompt", "system", &out); hit || err == nil || errors.Is(err, ErrJSONCacheDisabled) || provider.calls != 1 {
		t.Fatalf("read failure: %v %v", hit, err)
	}
	disabled := NewCachedClient(provider, "model-a", nil).(JSONCacheLookup)
	if hit, err := disabled.LookupCachedJSON(ctx, "prompt", "system", &out); hit || !errors.Is(err, ErrJSONCacheDisabled) || provider.calls != 1 {
		t.Fatalf("disabled: %v %v", hit, err)
	}
	unsupported := newPrefetchClient(provider, &fakeRunner{}, 32, quietLogger())
	if hit, err := unsupported.LookupCachedJSON(ctx, "prompt", "system", &out); hit || !errors.Is(err, ErrJSONCacheUnsupported) || provider.calls != 1 {
		t.Fatalf("unsupported: %v %v", hit, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if hit, err := reader.LookupCachedJSON(cancelled, "prompt", "system", &out); hit || !errors.Is(err, context.Canceled) || provider.calls != 1 {
		t.Fatalf("cancelled: %v %v", hit, err)
	}
}

func TestLookupCachedJSONValidatesAndHonorsCancellation(t *testing.T) {
	ctx := context.Background()
	provider := &cacheTestClient{response: `{"score":4}`}
	store := &memoryCacheStore{values: map[string]string{}}
	cached := NewCachedClient(provider, "model-a", store)
	var result cacheLookupValidated
	if err := cached.GenerateJSON(ctx, "prompt", "system", &result); err != nil {
		t.Fatal(err)
	}
	for key := range store.values {
		store.values[key] = `{"score":0}`
	}
	result.Score = 8
	reader := cached.(JSONCacheLookup)
	if hit, err := reader.LookupCachedJSON(ctx, "prompt", "system", &result); hit || !errors.Is(err, ErrJSONCacheInvalid) || result.Score != 8 {
		t.Fatalf("validation: %v %v %+v", hit, err, result)
	}
	for key := range store.values {
		store.values[key] = `null`
	}
	if hit, err := reader.LookupCachedJSON(ctx, "prompt", "system", &result); hit || !errors.Is(err, ErrJSONCacheInvalid) || result.Score != 8 {
		t.Fatalf("null: %v %v %+v", hit, err, result)
	}
	cancelled, cancel := context.WithCancel(ctx)
	reader = NewCachedClient(provider, "model-a", cancellingLookupStore{cancel: cancel}).(JSONCacheLookup)
	if hit, err := reader.LookupCachedJSON(cancelled, "prompt", "system", &result); hit || !errors.Is(err, context.Canceled) || result.Score != 8 || provider.calls != 1 {
		t.Fatalf("cancel during read: %v %v %+v calls=%d", hit, err, result, provider.calls)
	}
}

type lookupCacheJobs struct {
	*memoryCacheStore
	*memoryJobs
}

func TestLookupCachedJSONRespectsBatchAnswersAndPendingWork(t *testing.T) {
	ctx := context.Background()
	provider := &cacheTestClient{}
	store := &lookupCacheJobs{&memoryCacheStore{values: map[string]string{}}, &memoryJobs{jobs: map[string]string{}}}
	cached := NewCachedClient(provider, "model-a", store)
	wrapped := newPrefetchClient(cached, &fakeRunner{}, 32, quietLogger()).WithCache("model-a", store)
	out := cacheLookupResult{Score: 9}
	req := Request{Prompt: "prompt", System: "system", JSON: true, Schema: jsonResponseSchema(&out)}
	key := requestKey(req.vertexRequest())
	wrapped.answers[key] = prefetchedAnswer{text: `{"score":4}`, batchID: 1}
	wrapped.batchResults[1] = struct{}{}
	if hit, err := wrapped.LookupCachedJSON(ctx, req.Prompt, req.System, &out); !hit || err != nil || out.Score != 4 {
		t.Fatalf("batch answer: hit=%v err=%v out=%+v", hit, err, out)
	}
	if len(store.values) != 0 || len(wrapped.served) != 0 || provider.calls != 0 {
		t.Fatal("lookup must not persist, consume, or generate")
	}
	wrapped.answers[key] = prefetchedAnswer{text: `null`, batchID: 1}
	out.Score = 9
	if hit, err := wrapped.LookupCachedJSON(ctx, req.Prompt, req.System, &out); hit || !errors.Is(err, ErrJSONCacheInvalid) || out.Score != 9 {
		t.Fatalf("invalid answer: hit=%v err=%v out=%+v", hit, err, out)
	}
	delete(wrapped.answers, key)
	wrapped.pending[key] = pendingRequests([]Request{req}, nil)
	if hit, err := wrapped.LookupCachedJSON(ctx, req.Prompt, req.System, &out); hit || err == nil {
		t.Fatalf("in-memory pending: hit=%v err=%v", hit, err)
	}
	delete(wrapped.pending, key)
	store.jobs[persistentRequestKey("model-a", req)] = fakeJobName
	if hit, err := wrapped.LookupCachedJSON(ctx, req.Prompt, req.System, &out); hit || err == nil {
		t.Fatalf("durable pending: hit=%v err=%v", hit, err)
	}
	if len(store.values) != 0 || len(wrapped.served) != 0 || provider.calls != 0 {
		t.Fatal("lookup must not persist, consume, or generate")
	}
}
