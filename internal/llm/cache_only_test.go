package llm

import (
	"context"
	"errors"
	"testing"
)

type unavailableCache struct{}

func (unavailableCache) GetLLMCache(string) (string, bool, error) {
	return "", false, errors.New("offline")
}
func (unavailableCache) PutLLMCache(string, string) error { return errors.New("offline") }

func TestCacheOnlyJSONNeverCallsProvider(t *testing.T) {
	ctx := context.Background()
	live := &cacheTestClient{response: `{"score":4}`}
	store := &memoryCacheStore{values: map[string]string{}}
	// Production composes provider -> health tracking -> durable cache ->
	// optional prefetch; a cache hit must not reach the health wrapper.
	tracked := NewHealthMonitor().Wrap("primary", "model-a", live)
	cached := NewCachedClient(tracked, "model-a", store)
	wrapped := newPrefetchClient(cached, &fakeRunner{}, 32, quietLogger())
	reader := JSONCacheReader(wrapped)
	type result struct {
		Score int `json:"score"`
	}
	var out result
	if reader.CachedJSON(ctx, "prompt", "system", &out) || live.calls != 0 {
		t.Fatal("cache miss invoked provider or reported hit")
	}
	if err := cached.GenerateJSON(ctx, "prompt", "system", &out); err != nil {
		t.Fatal(err)
	}
	out = result{}
	if !reader.CachedJSON(ctx, "prompt", "system", &out) || out.Score != 4 || live.calls != 1 {
		t.Fatalf("cache hit: result=%+v calls=%d", out, live.calls)
	}
	if reader.CachedJSON(ctx, "other", "system", &out) || live.calls != 1 {
		t.Fatal("different prompt reached provider")
	}
	for key := range store.values {
		store.values[key] = `{"score":"invalid"}`
	}
	out = result{Score: 9}
	if reader.CachedJSON(ctx, "prompt", "system", &out) || out.Score != 9 || live.calls != 1 {
		t.Fatal("invalid cache returned data or reached provider")
	}
	broken := NewCachedClient(live, "model-a", unavailableCache{}).(JSONCacheReader)
	if broken.CachedJSON(ctx, "prompt", "system", &out) || live.calls != 1 {
		t.Fatal("broken cache reached provider")
	}
	disabled := NewCachedClient(live, "model-a", nil).(JSONCacheReader)
	if disabled.CachedJSON(ctx, "prompt", "system", &out) || live.calls != 1 {
		t.Fatal("disabled cache reached provider")
	}
	unsupported := newPrefetchClient(live, &fakeRunner{}, 32, quietLogger())
	if unsupported.CachedJSON(ctx, "prompt", "system", &out) || live.calls != 1 {
		t.Fatal("unsupported wrapper reached provider")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if reader.CachedJSON(cancelled, "prompt", "system", &out) || live.calls != 1 {
		t.Fatal("cancelled cache read reached provider")
	}
}
