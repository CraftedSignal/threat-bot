package llm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
)

// CachePolicyVersion invalidates JSON artifacts when decoding/validation policy changes.
// Model, full prompts and expected schema are independently included in every key.
// The legacy prefix is a durable protocol: changing it would lose paid-job recovery.
const CachePolicyVersion = "ti-bot-json-v2"

type CacheStore interface {
	GetLLMCache(key string) (response string, ok bool, err error)
	PutLLMCache(key, response string) error
}

// CacheInsertStore reserves a request manifest without replacing an artifact
// another process has already saved. False leaves the existing value unchanged.
type CacheInsertStore interface {
	PutLLMCacheIfAbsent(key, response string) (inserted bool, err error)
}

// ValidatedResponse can reject syntactically valid but unusable model JSON.
// Validation runs on fresh decoded data before it reaches callers or durable cache.
type ValidatedResponse interface{ ValidateLLMResponse() error }

type groundingRecoveryCacheKey struct{}

// WithGroundingRecoveryRound isolates only independent review during one
// already reserved contract-recovery round. It never changes model text.
func WithGroundingRecoveryRound(ctx context.Context, round string) context.Context {
	return context.WithValue(ctx, groundingRecoveryCacheKey{}, round)
}

type cachedClient struct {
	inner  Client
	model  string
	store  CacheStore
	logger *slog.Logger
}

func NewCachedClient(inner Client, model string, store CacheStore, loggers ...*slog.Logger) Client {
	logger := slog.Default()
	if len(loggers) > 0 && loggers[0] != nil {
		logger = loggers[0]
	}
	return &cachedClient{inner: inner, model: model, store: store, logger: logger}
}
func (c *cachedClient) Generate(ctx context.Context, prompt, system string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return c.inner.Generate(ctx, prompt, system)
}

// Initial assembly is memoized: an identical successful generation can
// survive checkpoint invalidation while current domain validation and independent
// grounding still run. Dedicated independent reviews retain the exact adjudication
// separately. Primary verdicts and repairs stay live within their durable budget.
func (c *cachedClient) GenerateStructured(ctx context.Context, prompt, system string, schema *Schema, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !cacheableStructuredStage(callMetadata(ctx).Stage) || schema == nil {
		return c.inner.GenerateStructured(ctx, prompt, system, schema, out)
	}
	// Keep constrained generations separate from unconstrained JSON artifacts,
	// even when their model, text and expected Go shape happen to match.
	key := cachedStructuredRequestKey(ctx, c.model, prompt, system, schema)
	if text, ok := readPersistent(ctx, c.store, c.logger, c.model, key); ok {
		if err := fillFresh(out, func(fresh any) error { return DecodeStructured(text, fresh) }); err == nil {
			return nil
		}
		cacheLog(ctx, c.logger, c.model, key, "invalid")
	}
	if err := fillFresh(out, func(fresh any) error {
		return c.inner.GenerateStructured(ctx, prompt, system, schema, fresh)
	}); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if encoded, err := json.Marshal(out); err == nil {
		writePersistent(ctx, c.store, c.logger, c.model, key, string(encoded))
	}
	return nil
}

func cacheableStructuredStage(stage string) bool {
	return stage == "assembly" || stage == GroundingReviewStage
}

func cachedStructuredRequestKey(ctx context.Context, model, prompt, system string, schema *Schema) string {
	key := structuredRequestKey(model, prompt, system, schema)
	if callMetadata(ctx).Stage == GroundingReviewStage {
		// Keep existing assembly identities unchanged and isolate the new
		// adjudication role even when every wire input happens to be identical.
		namespace := GroundingReviewStage
		if round, _ := ctx.Value(groundingRecoveryCacheKey{}).(string); round != "" {
			namespace += "\x00contract-recovery-v1\x00" + round
		}
		digest := sha256.Sum256([]byte(namespace + "\x00" + key))
		return hex.EncodeToString(digest[:])
	}
	return key
}

func structuredRequestKey(model, prompt, system string, schema *Schema) string {
	digest := sha256.Sum256([]byte(CachePolicyVersion + "\x00structured-generation-v1\x00" + model + "\x00" + schemaKey(schema) + "\x00" + system + "\x00" + prompt))
	return hex.EncodeToString(digest[:])
}

// CachedStructured makes no provider call or cache write. As with generation,
// only assembly and independent-review results are eligible, and decoding
// rechecks the contract.
func (c *cachedClient) CachedStructured(ctx context.Context, prompt, system string, schema *Schema, out any) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !cacheableStructuredStage(callMetadata(ctx).Stage) || schema == nil {
		return false, nil
	}
	if c.store == nil {
		return false, nil
	}
	key := cachedStructuredRequestKey(ctx, c.model, prompt, system, schema)
	value, ok, err := c.store.GetLLMCache(key)
	if err != nil {
		cacheLog(ctx, c.logger, c.model, key, "read_error")
		return false, fmt.Errorf("read structured assembly cache: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !ok {
		cacheLog(ctx, c.logger, c.model, key, "miss")
		return false, nil
	}
	if err := fillFresh(out, func(fresh any) error { return DecodeStructured(value, fresh) }); err != nil {
		cacheLog(ctx, c.logger, c.model, key, "invalid")
		return false, nil
	}
	cacheLog(ctx, c.logger, c.model, key, "hit")
	return true, nil
}
func (c *cachedClient) GenerateJSON(ctx context.Context, prompt, system string, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	req := Request{Prompt: prompt, System: system, JSON: true, Schema: jsonResponseSchema(out)}
	key := persistentRequestKey(c.model, req)
	if text, ok := readPersistent(ctx, c.store, c.logger, c.model, key); ok {
		if err := decodeInto(text, out); err == nil {
			return nil
		}
		cacheLog(ctx, c.logger, c.model, key, "invalid")
	}
	if err := fillFresh(out, func(fresh any) error { return c.inner.GenerateJSON(ctx, prompt, system, fresh) }); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if encoded, err := json.Marshal(out); err == nil {
		writePersistent(ctx, c.store, c.logger, c.model, key, string(encoded))
	}
	return nil
}

// CachedJSON deliberately performs no provider calls and no cache writes.
func (c *cachedClient) CachedJSON(ctx context.Context, prompt, system string, out any) bool {
	if ctx.Err() != nil {
		return false
	}
	req := Request{Prompt: prompt, System: system, JSON: true, Schema: jsonResponseSchema(out)}
	text, ok := readPersistent(ctx, c.store, c.logger, c.model, persistentRequestKey(c.model, req))
	return ok && fillFresh(out, func(fresh any) error { return decodeInto(text, fresh) }) == nil && ctx.Err() == nil
}

// LookupCachedJSON distinguishes a miss from an unavailable or corrupt cache.
// It uses the same key and decoding policy as GenerateJSON without generating.
func (c *cachedClient) LookupCachedJSON(ctx context.Context, prompt, system string, out any) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if c.store == nil {
		return false, ErrJSONCacheDisabled
	}
	target := reflect.ValueOf(out)
	if !target.IsValid() || target.Kind() != reflect.Pointer || target.IsNil() {
		return false, fmt.Errorf("model response target must be a non-nil pointer")
	}
	req := Request{Prompt: prompt, System: system, JSON: true, Schema: jsonResponseSchema(out)}
	key := persistentRequestKey(c.model, req)
	value, ok, err := c.store.GetLLMCache(key)
	if err != nil {
		cacheLog(ctx, c.logger, c.model, key, "read_error")
		return false, fmt.Errorf("read JSON cache: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !ok {
		cacheLog(ctx, c.logger, c.model, key, "miss")
		return false, nil
	}
	var decoded any
	if err := unmarshalJSON(value, &decoded); err != nil || decoded == nil {
		cacheLog(ctx, c.logger, c.model, key, "invalid")
		return false, ErrJSONCacheInvalid
	}
	fresh := reflect.New(target.Elem().Type())
	if err := decodeInto(value, fresh.Interface()); err != nil {
		cacheLog(ctx, c.logger, c.model, key, "invalid")
		return false, ErrJSONCacheInvalid
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	target.Elem().Set(fresh.Elem())
	cacheLog(ctx, c.logger, c.model, key, "hit")
	return true, nil
}
func jsonResponseSchema(out any) *Schema {
	if out == nil {
		return nil
	}
	s, _ := schemaOfType(reflect.TypeOf(out))
	return s
}
func persistentRequestKey(model string, req Request) string {
	if req.Structured {
		wire, _ := json.Marshal(req.vertexRequest())
		digest := sha256.Sum256([]byte(CachePolicyVersion + "\x00structured-batch-v1\x00" + model + "\x00" + req.Scope + "\x00" + string(wire)))
		return hex.EncodeToString(digest[:])
	}
	digest := sha256.Sum256([]byte(CachePolicyVersion + "\x00" + model + "\x00" + schemaKey(req.Schema) + "\x00" + req.System + "\x00" + req.Prompt))
	return hex.EncodeToString(digest[:])
}
func cacheLog(ctx context.Context, logger *slog.Logger, model, key, result string) {
	loggerOrDefault(logger).InfoContext(ctx, "llm cache", append(logAttrs(ctx), "model", model, "cache_key", key, "tier", "persistent", "result", result)...)
}
func readPersistent(ctx context.Context, store CacheStore, logger *slog.Logger, model, key string) (string, bool) {
	if store == nil || ctx.Err() != nil {
		return "", false
	}
	text, ok, err := store.GetLLMCache(key)
	if err != nil {
		cacheLog(ctx, logger, model, key, "read_error")
		return "", false
	}
	if !ok {
		cacheLog(ctx, logger, model, key, "miss")
		return "", false
	}
	var decoded any
	if err := unmarshalJSON(text, &decoded); err != nil || decoded == nil {
		cacheLog(ctx, logger, model, key, "invalid")
		return "", false
	}
	cacheLog(ctx, logger, model, key, "hit")
	return text, true
}
func writePersistent(ctx context.Context, store CacheStore, logger *slog.Logger, model, key, text string) bool {
	if store == nil || ctx.Err() != nil {
		return false
	}
	if err := store.PutLLMCache(key, text); err != nil {
		cacheLog(ctx, logger, model, key, "write_error")
		return false
	}
	cacheLog(ctx, logger, model, key, "stored")
	return true
}
