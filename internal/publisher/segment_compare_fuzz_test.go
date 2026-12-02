package publisher

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"testing"
)

// fuzzReferenceCompare implements the former whole-tree comparison and is a
// differential oracle for the lower-memory raw JSON comparator.
func fuzzReferenceCompare(a, b any) bool {
	switch x := a.(type) {
	case json.Number:
		y, ok := b.(json.Number)
		if !ok {
			return false
		}
		r, e := segmentNumberRat(string(x))
		if e != nil {
			return false
		}
		s, e := segmentNumberRat(string(y))
		return e == nil && r.Cmp(s) == 0
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, v := range x {
			other, ok := y[k]
			if !ok || !fuzzReferenceCompare(v, other) {
				return false
			}
		}
		return true
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i, v := range x {
			if !fuzzReferenceCompare(v, y[i]) {
				return false
			}
		}
		return true
	case nil:
		return b == nil
	default:
		return reflect.DeepEqual(a, b)
	}
}
func FuzzSegmentRawComparisonMatchesWholeTree(f *testing.F) {
	f.Add([]byte(`{"a":1e2,"b":[true,null,{"k":"é"}]}`), []byte(`{"b":[true,null,{"k":"\u00e9"}],"a":100.0}`))
	f.Add([]byte(`{"a\/b":["x\\\"y",9007199254740993]}`), []byte(`{"a/b":["x\\\"y",9007199254740992]}`))
	f.Add([]byte(`{"a":null}`), []byte(`{}`))
	f.Add([]byte(`[{},[],false,0.125]`), []byte(`[{},[],false,0.125]`))
	f.Fuzz(func(t *testing.T, first, second []byte) {
		if len(first) > 4096 || len(second) > 4096 || validateSegmentJSON(first) != nil || validateSegmentJSON(second) != nil {
			return
		}
		var a, b any
		da := json.NewDecoder(bytes.NewReader(first))
		da.UseNumber()
		db := json.NewDecoder(bytes.NewReader(second))
		db.UseNumber()
		if da.Decode(&a) != nil || db.Decode(&b) != nil {
			return
		}
		want := fuzzReferenceCompare(a, b)
		if got := segmentRawContentPreserved(first, second); got != want {
			t.Fatalf("raw comparison=%v, whole-tree=%v for %q and %q", got, want, first, second)
		}
	})
}

// TestSegmentRawComparisonStructured exercises valid nested documents, rather
// than relying on arbitrary fuzz bytes to happen to form valid JSON.
func TestSegmentRawComparisonStructured(t *testing.T) {
	r := rand.New(rand.NewSource(20261202))
	var value func(int) any
	value = func(depth int) any {
		n := r.Intn(7)
		if depth == 0 {
			n %= 4
		}
		switch n {
		case 0:
			return nil
		case 1:
			return r.Intn(2) == 1
		case 2:
			return json.Number([]string{"0", "-0", "1e2", "0.125", "9007199254740993"}[r.Intn(5)])
		case 3:
			return []string{"", "é", "a\\\"b", "nul\x00"}[r.Intn(4)]
		case 4:
			return []any{value(depth - 1), value(depth - 1)}
		default:
			return map[string]any{"a": value(depth - 1), fmt.Sprintf("key-%d", r.Intn(3)): value(depth - 1)}
		}
	}
	for i := 0; i < 1000; i++ {
		a := value(4)
		first, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		var formatted bytes.Buffer
		if err := json.Indent(&formatted, first, "", "  "); err != nil {
			t.Fatal(err)
		}
		mutated, err := json.Marshal(map[string]any{"wrapper": a})
		if err != nil {
			t.Fatal(err)
		}
		for _, second := range [][]byte{formatted.Bytes(), mutated} {
			var x, y any
			da := json.NewDecoder(bytes.NewReader(first))
			da.UseNumber()
			db := json.NewDecoder(bytes.NewReader(second))
			db.UseNumber()
			if err := da.Decode(&x); err != nil {
				t.Fatal(err)
			}
			if err := db.Decode(&y); err != nil {
				t.Fatal(err)
			}
			if got, want := segmentRawContentPreserved(first, second), fuzzReferenceCompare(x, y); got != want {
				t.Fatalf("case %d: raw=%v whole-tree=%v for %q and %q", i, got, want, first, second)
			}
		}
	}
}
