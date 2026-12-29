package llm

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Native HTTP controls written before the dispatch hook: a paused/expired
// owner must not POST after retry delay, nor between stages. GET recovery and
// nil-owner retries must keep existing behavior. Cache hits need no new POST.
func TestDispatchAuthorizationAtEveryActualPostAndRetry(t *testing.T) {
	for _, guarded := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary-nil", true: "lease-expired-after-first-post"}[guarded], func(t *testing.T) {
			var posts atomic.Int32
			var expired atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					n := posts.Add(1)
					if n == 1 {
						expired.Store(true)
						w.Header().Set("Retry-After", "0")
						w.WriteHeader(503)
						return
					}
				}
				w.WriteHeader(200)
			}))
			defer srv.Close()
			ctx := context.Background()
			denied := errors.New("lease expired")
			if guarded {
				ctx = WithDispatchAuthorization(ctx, func(context.Context) error {
					if expired.Load() {
						return denied
					}
					return nil
				})
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, strings.NewReader("unchanged-request"))
			resp, err := retryDo(srv.Client(), req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if guarded {
				if !errors.Is(err, denied) || posts.Load() != 1 {
					t.Fatalf("expired owner posted again: posts=%d err=%v", posts.Load(), err)
				}
			} else if err != nil || posts.Load() != 2 {
				t.Fatalf("nil owner retries changed: posts=%d err=%v", posts.Load(), err)
			}
			get, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
			resp, err = retryDo(srv.Client(), get)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if err != nil {
				t.Fatalf("read-only retained recovery blocked: %v", err)
			}
		})
	}
}

func TestCanonicalOwnedCallIdentityUsesExistingWireAndModelOwners(t *testing.T) {
	ctx := WithBatchScope(WithCallMetadata(context.Background(), CallMetadata{SourceID: "source", Stage: "grounding", AttemptID: "round"}), "exact-intent")
	a := newVertexAIClientWithHTTP("project", "eu", "model", http.DefaultClient)
	b := newVertexAIClientWithHTTP("project", "eu", "other-model", http.DefaultClient)
	var out struct {
		Value string `json:"value"`
	}
	schema := MustSchemaOf[struct {
		Value string `json:"value"`
	}]()
	first, err := CanonicalCallIdentity(ctx, a, CallStructured, "prompt", "system", schema, &out)
	if err != nil {
		t.Fatal(err)
	}
	same, err := CanonicalCallIdentity(ctx, NewCachedClient(a, "model", nil), CallStructured, "prompt", "system", schema, &out)
	if err != nil || first != same {
		t.Fatalf("wrapper changed actual request identity: %v", err)
	}
	for _, tc := range []struct {
		client Client
		ctx    context.Context
		prompt string
		schema *Schema
	}{{b, ctx, "prompt", schema}, {a, WithBatchScope(ctx, "different"), "prompt", schema}, {a, ctx, "changed", schema}, {a, ctx, "prompt", MustSchemaOf[struct {
		Other string `json:"other"`
	}]()}} {
		key, err := CanonicalCallIdentity(tc.ctx, tc.client, CallStructured, tc.prompt, "system", tc.schema, &out)
		if err != nil || key == first {
			t.Fatal("model/scope/request/schema drift reused completion", err)
		}
	}
}
