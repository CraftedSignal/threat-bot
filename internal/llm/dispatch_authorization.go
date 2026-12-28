package llm

import (
	"context"
	"net/http"
)

type dispatchAuthorizationKey struct{}

// WithDispatchAuthorization adds an owner fence immediately before each POST,
// including retries. It does not intercept cache hits or retained-work GETs.
// The owner, not this transport hook, persists dispatch and resolves ambiguity.
func WithDispatchAuthorization(ctx context.Context, authorize func(context.Context) error) context.Context {
	if authorize == nil {
		return ctx
	}
	return context.WithValue(ctx, dispatchAuthorizationKey{}, authorize)
}
func authorizeDispatch(req *http.Request) error {
	if req.Method != http.MethodPost {
		return nil
	}
	if authorize, ok := req.Context().Value(dispatchAuthorizationKey{}).(func(context.Context) error); ok {
		return authorize(req.Context())
	}
	return nil
}
