package publisher

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"
)

// segmentNumber keeps the historical float64 representation where JSON's
// round trip retains the value. Larger integers remain YAML numeric scalars.
// A value with no lossless supported representation fails closed.
func segmentNumber(n json.Number) (any, error) {
	original, err := segmentNumberRat(string(n))
	if err != nil {
		return nil, err
	}
	f, err := n.Float64()
	if err == nil {
		formatted := strconv.FormatFloat(f, 'g', -1, 64)
		encoded, ratErr := segmentNumberRat(formatted)
		if ratErr == nil && original.Cmp(encoded) == 0 {
			return f, nil
		}
	}
	if original.IsInt() {
		i := original.Num()
		if i.IsInt64() {
			return i.Int64(), nil
		}
		if i.Sign() >= 0 && i.IsUint64() {
			return i.Uint64(), nil
		}
	}
	return nil, fmt.Errorf("segment contains a number that cannot be represented without loss")
}

// Bound inputs before constructing big integers, including adversarial
// exponents that could otherwise allocate unbounded memory.
func segmentNumberRat(s string) (*big.Rat, error) {
	if len(s) > 512 {
		return nil, fmt.Errorf("segment number is too long")
	}
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		exp, err := strconv.Atoi(s[i+1:])
		if err != nil || exp < -1000 || exp > 1000 {
			return nil, fmt.Errorf("segment number exponent is out of range")
		}
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return nil, fmt.Errorf("invalid segment number")
	}
	return r, nil
}

func convertSegmentNumbers(v any) (any, error) {
	switch x := v.(type) {
	case json.Number:
		return segmentNumber(x)
	case map[string]any:
		for k, val := range x {
			converted, err := convertSegmentNumbers(val)
			if err != nil {
				return nil, err
			}
			x[k] = converted
		}
		return x, nil
	case []any:
		for i, val := range x {
			converted, err := convertSegmentNumbers(val)
			if err != nil {
				return nil, err
			}
			x[i] = converted
		}
		return x, nil
	default:
		return v, nil
	}
}

// Compare all source content with the typed re-encoding. Numbers
// are compared using exact decimal values rather than binary floating point.
func segmentContentPreserved(before, after any) bool {
	switch x := before.(type) {
	case json.Number:
		y, ok := after.(json.Number)
		if !ok {
			return false
		}
		a, e := segmentNumberRat(string(x))
		if e != nil {
			return false
		}
		b, e := segmentNumberRat(string(y))
		return e == nil && a.Cmp(b) == 0
	case map[string]any:
		result, ok := after.(map[string]any)
		if !ok || len(result) != len(x) {
			return false
		}
		for k, v := range x {
			if _, exists := result[k]; !exists {
				return false
			}
			if !segmentContentPreserved(v, result[k]) {
				return false
			}
		}
		return true
	case []any:
		result, ok := after.([]any)
		if !ok || len(result) != len(x) {
			return false
		}
		for i, v := range x {
			var other any
			if i < len(result) {
				other = result[i]
			}
			if !segmentContentPreserved(v, other) {
				return false
			}
		}
		return true
	case nil:
		return after == nil
	default:
		return reflect.DeepEqual(before, after)
	}
}

// Duplicate object keys cannot be reconstructed by Go maps or structs.
func validateSegmentJSON(raw []byte) error {
	if !utf8.Valid(raw) {
		return fmt.Errorf("segment contains invalid UTF-8")
	}
	// encoding/json substitutes U+FFFD for lone surrogate escapes. Check
	// escapes in string literals first so that data cannot silently change.
	inString := false
	for i := 0; i < len(raw); i++ {
		if !inString {
			if raw[i] == '"' {
				inString = true
			}
			continue
		}
		if raw[i] == '"' {
			inString = false
			continue
		}
		if raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return fmt.Errorf("invalid JSON escape")
		}
		if raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return fmt.Errorf("invalid Unicode escape")
		}
		value, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil {
			return fmt.Errorf("invalid Unicode escape")
		}
		i += 4
		if value >= 0xDC00 && value <= 0xDFFF {
			return fmt.Errorf("unpaired Unicode surrogate")
		}
		if value >= 0xD800 && value <= 0xDBFF {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return fmt.Errorf("unpaired Unicode surrogate")
			}
			low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if err != nil || low < 0xDC00 || low > 0xDFFF {
				return fmt.Errorf("unpaired Unicode surrogate")
			}
			i += 6
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var walk func() error
	walk = func() error {
		token, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			keys := map[string]struct{}{}
			for d.More() {
				keyToken, err := d.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok {
					return fmt.Errorf("invalid object key")
				}
				if _, exists := keys[key]; exists {
					return fmt.Errorf("segment has duplicate object keys")
				}
				keys[key] = struct{}{}
				if err := walk(); err != nil {
					return err
				}
			}
			end, err := d.Token()
			if err != nil {
				return err
			}
			if end != json.Delim('}') {
				return fmt.Errorf("invalid JSON object")
			}
			return nil
		case '[':
			for d.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			end, err := d.Token()
			if err != nil {
				return err
			}
			if end != json.Delim(']') {
				return fmt.Errorf("invalid JSON array")
			}
			return nil
		default:
			return fmt.Errorf("invalid JSON delimiter")
		}
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing JSON")
		}
		return err
	}
	return nil
}
