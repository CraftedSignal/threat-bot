package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const deepThinkingWire = `"thinkingConfig":{"thinkingLevel":"HIGH"}`

// A request that lets the model think longer is a request of its own. Failure
// cases: the answer of a request with default thinking is taken for it, from the
// store or from the output of a batch; its own answer matches nothing.
func TestDeepThinkingIsPartOfTheRequest(t *testing.T) {
	schema := MustSchemaOf[structuredBatchReply]()
	plain := structuredRequest(context.Background(), "p", "s", schema)
	deep := structuredRequest(WithDeepThinking(context.Background()), "p", "s", schema)
	if wire, _ := json.Marshal(deep.vertexRequest()); !strings.Contains(string(wire), deepThinkingWire) {
		t.Fatalf("request = %s", wire)
	}
	if persistentRequestKey("m", plain) == persistentRequestKey("m", deep) {
		t.Error("the store keeps both answers under one key")
	}
	want := map[string]struct{}{requestKey(deep.vertexRequest()): {}}
	for name, tc := range map[string]struct {
		echo     Request
		answered int
	}{"its own": {deep, 1}, "default thinking": {plain, 0}} {
		tally, err := collectBatchOutput(strings.NewReader(echoSchemaNulls(t, tc.echo.vertexRequest(), nil, nil)+"\n"), want, map[string]string{})
		if err != nil || tally.answered != tc.answered {
			t.Errorf("%s: %d answers, want %d (%v)", name, tally.answered, tc.answered, err)
		}
	}
}

// Failure case: only batch jobs carry the setting, so that the same step thinks
// less when it runs online.
func TestDeepThinkingReachesTheModelOnline(t *testing.T) {
	var body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body = string(raw)
		_, _ = io.WriteString(w, `{"candidates":[{"content":{"parts":[{"text":"{\"answer\":\"yes\"}"}]},"finishReason":"STOP"}]}`)
	}))
	defer server.Close()
	client := newVertexAIClientWithHTTP("p", "us-central1", "m", &http.Client{Transport: &rewriteTransport{base: server.Client().Transport, target: server.URL}})
	for _, deep := range []bool{false, true} {
		ctx := context.Background()
		if deep {
			ctx = WithDeepThinking(ctx)
		}
		var out structuredBatchReply
		if err := client.GenerateStructured(ctx, "p", "s", MustSchemaOf[structuredBatchReply](), &out); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(body, deepThinkingWire) != deep {
			t.Errorf("deep thinking = %t, request %s", deep, body)
		}
	}
}
