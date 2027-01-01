package pipeline

import (
	"reflect"
	"testing"
)

// The correction of a held draft runs in a pipeline that is put together field
// by field. Failure case: a new field is forgotten there, and its first use
// stops the bot with a nil pointer.
func TestHeldCorrectionPipelineHasWhatEveryPipelineHas(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	p := New(Config{DB: db, LLMClient: noopLLM{}, Logger: quietLogger(), Build: "v1"})
	parent, held := reflect.ValueOf(p).Elem(), reflect.ValueOf(p.heldCandidatePipeline(&heldCandidateOwner{parent: p})).Elem()
	var missing []string
	for i := range parent.NumField() {
		if !parent.Field(i).IsZero() && held.Field(i).IsZero() {
			missing = append(missing, parent.Type().Field(i).Name)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("the pipeline of a correction lacks %v, which New always sets", missing)
	}
}
