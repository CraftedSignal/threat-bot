package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// Native command regression, written before the shared ownership fence: paid
// CISA/Bluesky rebuild or merge work can later read the corrected row as a new
// base. Preview and transactional apply must both refuse that active owner.
// A terminal ReviewHold is an operator boundary, not a forever-active lease;
// an unrelated candidate must not block an exact selected-draft correction.
func TestCorrectPendingCLIActiveOrdinaryOwnerFence(t *testing.T) {
	for _, tc := range []struct {
		name, source, target, field string
		review, blocked             bool
	}{
		{"rocket-cisa-grounding", "cisa-kev:CVE-2026-155261", "selected", "rebuilddraftid", false, true},
		{"rocket-bluesky-assessment", "bluesky-discovery:retained", "selected", "rebuilddraftid", false, true},
		{"escaped-active-owner", "cisa-kev:escaped", "selected", "rebuilddraftid", false, true},
		{"alias-active-owner", "cisa-kev:alias", "selected", "rebuilddraftid", false, true},
		{"active-merge", "other:retained", "selected", "mergedraftid", false, true},
		{"terminal-operator-review", "nvd:CVE-2026-155261", "selected", "rebuilddraftid", true, false},
		{"easypanel-no-target-owner", "anssi:whole-advisory160325", "unrelated", "rebuilddraftid", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPendingFixture(t)
			preview := f.preview(t)
			payload, _ := yaml.Marshal(map[string]any{tc.field: tc.target, "reviewhold": tc.review, "stage": "grounding", "groundingdeferredstage": "grounding", "groundingdeferredreservation": "exact-paid-round", "groundingattemptcount": 1})
			if tc.name == "escaped-active-owner" {
				payload = []byte("rebuilddraftid: \"\\u0073elected\"\nreviewhold: false\n")
			}
			if tc.name == "alias-active-owner" {
				payload = []byte("target: &owner \"\\u0073elected\"\nrebuilddraftid: *owner\nreviewhold: false\n")
			}
			if err := f.db.PutProcessingCheckpoint(storage.ProcessingCheckpoint{SourceID: tc.source, InputKey: "original", Payload: string(payload)}); err != nil {
				t.Fatal(err)
			}
			before := f.tables(t)
			output, err := pendingCLI(f.config, "drafts", "correct-pending", "--id", "selected", "--file", f.file)
			if tc.blocked {
				if err == nil || !strings.Contains(string(output), "active ordinary") {
					t.Fatalf("active owner preview accepted: %v %s", err, output)
				}
				output, err = pendingCLI(f.config, f.applyArgs(preview)...)
				if err == nil || !strings.Contains(string(output), "active ordinary") {
					t.Fatalf("active owner apply accepted: %v %s", err, output)
				}
				if !reflect.DeepEqual(before, f.tables(t)) {
					t.Fatal("refused maintenance mutated ownership/canonical rows")
				}
			} else {
				if err != nil {
					t.Fatalf("non-active/exact-unrelated control blocked: %v %s", err, output)
				}
				var got map[string]any
				if json.Unmarshal(output, &got) != nil {
					t.Fatal("invalid preview")
				}
				if _, err := pendingCLI(f.config, f.applyArgs(got)...); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
