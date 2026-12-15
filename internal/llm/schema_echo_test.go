package llm

import (
	"encoding/json"
	"strings"
	"testing"
)

// Vertex echoes each request of a batch with a response schema whose properties
// are the union of the property names in the batch; names the request did not
// declare carry a JSON null. These tests build that echo from synthetic schemas.

func echoSchemaNulls(t *testing.T, req vertexRequest, topNulls, itemNulls []string) string {
	t.Helper()
	encoded, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var echo map[string]any
	if err := json.Unmarshal(encoded, &echo); err != nil {
		t.Fatal(err)
	}
	schema := echo["generationConfig"].(map[string]any)["responseSchema"].(map[string]any)
	props := schema["properties"].(map[string]any)
	for _, n := range topNulls {
		props[n] = nil
	}
	if items, ok := props["rows"].(map[string]any); ok {
		inner := items["items"].(map[string]any)["properties"].(map[string]any)
		for _, n := range itemNulls {
			inner[n] = nil
		}
	}
	line, _ := json.Marshal(map[string]any{
		"request": echo,
		"status":  "",
		"response": map[string]any{"candidates": []any{map[string]any{
			"content":      map[string]any{"role": "model", "parts": []any{map[string]any{"text": `{"ok":true}`}}},
			"finishReason": "STOP",
		}}},
	})
	return string(line)
}

func obj(props map[string]*Schema) *Schema { return &Schema{Type: TypeObject, Properties: props} }
func str() *Schema                         { return &Schema{Type: TypeString} }

func rowsSchema(inner map[string]*Schema) *Schema {
	return obj(map[string]*Schema{"rows": {Type: TypeArray, Items: obj(inner)}})
}

func collectEchoed(t *testing.T, variants []*Schema, nullsFor func(i int) ([]string, []string)) (batchTally, map[string]string, int) {
	t.Helper()
	want := map[string]struct{}{}
	var lines []string
	for i, s := range variants {
		req := newStructuredVertexRequest("prompt "+string(rune('a'+i)), "system", s)
		want[requestKey(req)] = struct{}{}
		top, item := nullsFor(i)
		lines = append(lines, echoSchemaNulls(t, req, top, item))
	}
	answers := map[string]string{}
	tally, err := collectBatchOutput(strings.NewReader(strings.Join(lines, "\n")+"\n"), want, answers)
	if err != nil {
		t.Fatal(err)
	}
	return tally, answers, len(want)
}

func TestCollectBatchOutputMatchesEchoWithNullSchemaPropertiesNoSuperset(t *testing.T) {
	// Neither variant's property names contain the other's.
	a := rowsSchema(map[string]*Schema{"kind": str(), "quote": str()})
	b := rowsSchema(map[string]*Schema{"kind": str(), "subject": str()})
	a.Properties["issues"] = str()
	b.Properties["evidence"] = str()
	tally, answers, n := collectEchoed(t, []*Schema{a, b, a, b}, func(i int) ([]string, []string) {
		if i%2 == 0 {
			return []string{"evidence"}, []string{"subject"}
		}
		return []string{"issues"}, []string{"quote"}
	})
	if tally.answered != 4 || len(answers) != n || tally.unmatched != 0 || tally.failed != 0 || tally.malformed != 0 {
		t.Fatalf("tally = %+v, answers = %d, want all 4 answered and nothing unmatched", tally, len(answers))
	}
}

func TestCollectBatchOutputMatchesEchoWithNullSchemaPropertiesSuperset(t *testing.T) {
	narrow := rowsSchema(map[string]*Schema{"kind": str()})
	wide := rowsSchema(map[string]*Schema{"kind": str(), "subject": str()})
	tally, answers, n := collectEchoed(t, []*Schema{narrow, wide, narrow}, func(i int) ([]string, []string) {
		if i == 1 {
			return nil, nil
		}
		return nil, []string{"subject"}
	})
	if tally.answered != 3 || len(answers) != n || tally.unmatched != 0 {
		t.Fatalf("tally = %+v, answers = %d, want all 3 answered", tally, len(answers))
	}
}

func TestCollectBatchOutputStillRejectsEchoThatDiffersInRequest(t *testing.T) {
	s := rowsSchema(map[string]*Schema{"kind": str()})
	req := newStructuredVertexRequest("prompt", "system", s)
	want := map[string]struct{}{requestKey(req): {}}
	for name, other := range map[string]vertexRequest{
		"system":   newStructuredVertexRequest("prompt", "other system", s),
		"contents": newStructuredVertexRequest("other prompt", "system", s),
		"schema":   newStructuredVertexRequest("prompt", "system", rowsSchema(map[string]*Schema{"kind": {Type: TypeInteger}})),
	} {
		line := echoSchemaNulls(t, other, []string{"extra"}, nil)
		tally, err := collectBatchOutput(strings.NewReader(line+"\n"), want, map[string]string{})
		if err != nil {
			t.Fatal(err)
		}
		if tally.unmatched != 1 || tally.answered != 0 {
			t.Errorf("%s: tally = %+v, want one unmatched", name, tally)
		}
	}
}

func TestSchemaKeyIgnoresNullValuedPropertiesAtEveryDepth(t *testing.T) {
	base := rowsSchema(map[string]*Schema{"kind": str()})
	withNulls := rowsSchema(map[string]*Schema{"kind": str(), "ghost": nil})
	withNulls.Properties["top"] = nil
	withNulls.Properties["rows"].Items.Properties["kind"] = &Schema{Type: TypeString}
	if schemaKey(base) != schemaKey(withNulls) {
		t.Fatalf("null properties changed the key:\n%s\n%s", schemaKey(base), schemaKey(withNulls))
	}
	// A null in a nested object (not only inside an array item) is ignored too.
	nested := obj(map[string]*Schema{"outer": obj(map[string]*Schema{"x": str()})})
	nestedNull := obj(map[string]*Schema{"outer": obj(map[string]*Schema{"x": str(), "y": nil})})
	if schemaKey(nested) != schemaKey(nestedNull) {
		t.Fatal("nil property inside a nested object changed the key")
	}
	// The caller's schema is not modified.
	if _, ok := withNulls.Properties["top"]; !ok {
		t.Fatal("schemaKey mutated its argument")
	}
	if _, ok := withNulls.Properties["rows"].Items.Properties["ghost"]; !ok {
		t.Fatal("schemaKey mutated its argument")
	}
}

func TestSchemaKeyDistinguishesNonNilDifferences(t *testing.T) {
	base := rowsSchema(map[string]*Schema{"kind": str()})
	cases := map[string]*Schema{
		"extra property":   rowsSchema(map[string]*Schema{"kind": str(), "more": str()}),
		"renamed property": rowsSchema(map[string]*Schema{"type": str()}),
		"type":             rowsSchema(map[string]*Schema{"kind": {Type: TypeInteger}}),
		"nested enum":      rowsSchema(map[string]*Schema{"kind": {Type: TypeString, Enum: []string{"a"}}}),
		"nested required": func() *Schema {
			s := rowsSchema(map[string]*Schema{"kind": str()})
			s.Properties["rows"].Items.Required = []string{"kind"}
			return s
		}(),
		"nested description":     rowsSchema(map[string]*Schema{"kind": {Type: TypeString, Description: "d"}}),
		"non-nil empty replaces": rowsSchema(map[string]*Schema{"kind": {}}),
	}
	for name, s := range cases {
		if schemaKey(s) == schemaKey(base) {
			t.Errorf("%s: key did not change", name)
		}
	}
}

// Request keys are persisted; a schema without null properties must keep the
// exact bytes it always had.
func TestSchemaKeyIsUnchangedWithoutNullProperties(t *testing.T) {
	full := obj(map[string]*Schema{
		"a": {Type: TypeString, Enum: []string{"x", "y"}, Description: "d", Format: "date-time"},
		"b": {Type: TypeArray, Items: obj(map[string]*Schema{"c": {Type: TypeInteger}}), Required: nil},
		"d": obj(map[string]*Schema{"e": obj(map[string]*Schema{"f": {Type: TypeBoolean}})}),
	})
	full.Required = []string{"a"}
	full.PropertyOrdering = []string{"a", "b", "d"}
	schemas := []*Schema{
		full,
		{Type: TypeObject}, // no properties at all
		{Type: TypeObject, Properties: map[string]*Schema{}}, // empty non-nil map: omitted, as before
		{Type: TypeArray, Items: &Schema{Type: TypeString}},
		MustSchemaOf[schemaSample](),
		MustSchemaOf[schemaInner](),
		MustSchemaOf[[]schemaInner](),
	}
	for i, s := range schemas {
		want, _ := json.Marshal(s)
		if got := schemaKey(s); got != string(want) {
			t.Errorf("schema %d: key changed\n got %s\nwant %s", i, got, want)
		}
	}
	if schemaKey(nil) != "" {
		t.Error("nil schema key must stay empty")
	}
}
