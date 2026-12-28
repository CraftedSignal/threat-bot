package llm

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

type CallKind string

const (
	CallText       CallKind = "text"
	CallJSON       CallKind = "json"
	CallStructured CallKind = "structured"
)

// CanonicalCallIdentity composes the existing model, wire, cache-policy,
// schema, scope and stage owners for a caller's durable, private completion.
// It never constructs a provider, looks up a response, or changes paid keys.
func CanonicalCallIdentity(ctx context.Context, client Client, kind CallKind, prompt, system string, schema *Schema, out any) (string, error) {
	model, backend, err := callModelIdentity(client)
	if err != nil {
		return "", err
	}
	scope, _ := ctx.Value(batchScopeContextKey{}).(string)
	req := Request{Prompt: prompt, System: system, JSON: kind != CallText, Structured: kind == CallStructured, Schema: schema, Scope: scope, Metadata: callMetadata(ctx)}
	switch kind {
	case CallText:
		req.Schema = nil
	case CallJSON:
		req.Schema = jsonResponseSchema(out)
	case CallStructured:
		if schema == nil {
			return "", fmt.Errorf("structured completion requires schema")
		}
	default:
		return "", fmt.Errorf("unknown owned call kind")
	}
	round, _ := ctx.Value(groundingRecoveryCacheKey{}).(string)
	raw, err := json.Marshal([]any{kind, backend, persistentRequestKey(model, req), req.vertexRequest(), scope, req.Metadata, round})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}
func callModelIdentity(client Client) (model, backend string, err error) {
	switch c := client.(type) {
	case *VertexAIClient:
		return c.model, "vertex:" + c.project + ":" + c.location, nil
	case *OllamaClient:
		return c.model, "ollama:" + c.endpoint, nil
	case *admissionClient:
		return callModelIdentity(c.inner)
	case *trackingClient:
		return callModelIdentity(c.inner)
	case *cachedClient:
		m, b, e := callModelIdentity(c.inner)
		if e == nil {
			if m != c.model {
				return "", "", fmt.Errorf("configured cache model differs from provider")
			}
			return m, b, nil
		}
		if c.model != "" {
			return c.model, fmt.Sprintf("configured:%T", c.inner), nil
		}
	case *PrefetchClient:
		m, b, e := callModelIdentity(c.live)
		if e == nil {
			if c.model != "" && m != c.model {
				return "", "", fmt.Errorf("configured batch model differs from live provider")
			}
			return m, b, nil
		}
	}
	return "", "", fmt.Errorf("client has no canonical model identity")
}
