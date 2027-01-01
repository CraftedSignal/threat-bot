package llm

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// Failure cases: work is held responsible for an outage of its provider, or a
// request that can never succeed counts as an outage and is paid for again.
func TestIsProviderFailure(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"none":              {nil, false},
		"overloaded":        {&HTTPError{StatusCode: 503}, true},
		"rate limit":        {&HTTPError{StatusCode: 429}, true},
		"model withdrawn":   {&HTTPError{StatusCode: 404}, true},
		"timeout":           {context.DeadlineExceeded, true},
		"no connection":     {fmt.Errorf("checking: %w", &RequestError{Err: errors.New("connection refused")}), true},
		"request too large": {&HTTPError{StatusCode: 400}, false},
		"unusable answer":   {&OutputError{Err: errors.New("no JSON")}, false},
		"our own check":     {errors.New("no extraction"), false},
	} {
		if got := IsProviderFailure(tc.err); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}
