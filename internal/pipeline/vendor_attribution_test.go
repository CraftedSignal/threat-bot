package pipeline

import (
	"context"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
)

type metadataInferLLM struct {
	inferMockLLM
	metadata llm.CallMetadata
}

func (m *metadataInferLLM) GenerateJSON(ctx context.Context, prompt, system string, out any) error {
	m.metadata = llm.CallMetadataFromContext(ctx)
	return m.inferMockLLM.GenerateJSON(ctx, prompt, system, out)
}
func TestVendorInferenceAttributesStageAndPreservesContext(t *testing.T) {
	client := &metadataInferLLM{inferMockLLM: inferMockLLM{resp: `{"affected_vendors":[],"affected_products":[]}`}}
	ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{SourceID: "nvd:test", AttemptID: "attempt-1", Stage: "previous"})
	_, _, err := InferVendorProduct(ctx, client, "CVE-2026-12345", "source", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := llm.CallMetadata{SourceID: "nvd:test", AttemptID: "attempt-1", Stage: "vendor_inference"}
	if client.metadata != want {
		t.Fatalf("metadata = %+v, want %+v", client.metadata, want)
	}
}
