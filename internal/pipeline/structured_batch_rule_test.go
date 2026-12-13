package pipeline

import (
	"context"
	"errors"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
)

// Suspending a repair for a paid batch must leave the entire candidate intact;
// it is neither an unusable repair nor permission to continue validation.
func TestRuleRepairPropagatesPendingBatchWithoutChangingBrief(t *testing.T) {
	pending := &llm.PendingBatchError{Keys: []string{"reserved-rule-slot"}}
	client := referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error {
		return pending
	}}
	got, notes, err := NewBriefAssembler(client).RepairRules(context.Background(), repairBrief)
	var wait *llm.PendingBatchError
	if !errors.As(err, &wait) || wait != pending {
		t.Fatalf("pending repair was swallowed: %v", err)
	}
	if got != repairBrief || len(notes) != 0 {
		t.Fatalf("pending repair changed candidate or validation notes: %v", notes)
	}
}
