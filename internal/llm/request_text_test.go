package llm

import (
	"context"
	"testing"
	"time"
)

// Ways a request whose text is not valid UTF-8 can lose its paid batch answer.
// The JSON encoder writes U+FFFD for every byte that is not UTF-8, and batch
// output echoes the text the provider received. The answer is filed under the
// key of that echo.
//
//  1. The prompt holds such a byte (a title cut inside a character): the echo
//     gets another key than the request, the answer matches nothing, and the
//     request goes to manual review although its answer is in the output.
//  2. The system instruction holds one: the same.
//  3. Several such bytes follow each other: the encoder writes one U+FFFD for
//     each, so text settled with a single replacement still misses.
//  4. Valid text changes on the way: multi-byte characters, a literal U+FFFD
//     and the characters the encoder escapes must stay as they are, because
//     the keys of earlier requests are stored.
func TestBatchAnswerOfARequestWithInvalidUTF8IsMatched(t *testing.T) {
	api := &fakeBatchAPI{states: []string{jobSucceeded}}
	batch, stop := newTestBatch(api, time.Millisecond, 5*time.Second)
	defer stop()

	const validPrompt, validSystem = "Title: Example Express – <b> & \u2028 \ufffd", "you score – strictly"
	requests := map[string]Request{
		"byte of a cut character in the prompt": {Prompt: "Title: Example Express \xe2...\nSource: nvd", System: "you score", JSON: true},
		"two such bytes in the system text":     {Prompt: "score this item", System: "you score \xe2\x80", JSON: true},
		"valid text":                            {Prompt: validPrompt, System: validSystem, JSON: true},
	}
	all := make([]Request, 0, len(requests))
	for _, req := range requests {
		all = append(all, req)
	}
	answers, err := batch.run(context.Background(), all)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for name, req := range requests {
		if _, ok := answers[keyOf(req)]; !ok {
			t.Errorf("%s: the answer is not filed under the key of its request", name)
		}
	}
	if len(answers) != len(requests) {
		t.Errorf("got %d answers, want %d", len(answers), len(requests))
	}

	sent := requests["valid text"].vertexRequest()
	if got := sent.Contents[0].Parts[0].Text; got != validPrompt {
		t.Errorf("valid prompt changed to %q", got)
	}
	if got := sent.SystemInstruction.Parts[0].Text; got != validSystem {
		t.Errorf("valid system text changed to %q", got)
	}
}
