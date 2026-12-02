package publisher

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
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

// Compare valid JSON using slices into the input, rather than retaining two
// generic trees or copying each nested raw value. validateSegmentJSON has
// already checked the source; json.Marshal produced the candidate.
func segmentRawContentPreserved(before, after []byte) bool {
	if !json.Valid(before) || !json.Valid(after) {
		return false
	}
	return compareSegmentJSON(bytes.TrimSpace(before), bytes.TrimSpace(after))
}

func compareSegmentJSON(before, after []byte) bool {
	if len(before) == 0 || len(after) == 0 {
		return false
	}
	switch before[0] {
	case '{':
		x, ok := segmentObjectFields(before)
		if !ok {
			return false
		}
		y, ok := segmentObjectFields(after)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, v := range x {
			other, exists := y[k]
			if !exists || !compareSegmentJSON(v, other) {
				return false
			}
		}
		return true
	case '[':
		if after[0] != '[' {
			return false
		}
		x := bytes.TrimSpace(before[1 : len(before)-1])
		y := bytes.TrimSpace(after[1 : len(after)-1])
		for len(x) > 0 && len(y) > 0 {
			a, ar, ok := nextSegmentJSONValue(x)
			if !ok {
				return false
			}
			b, br, ok := nextSegmentJSONValue(y)
			if !ok || !compareSegmentJSON(a, b) {
				return false
			}
			x = bytes.TrimSpace(ar)
			y = bytes.TrimSpace(br)
			if len(x) > 0 {
				if x[0] != ',' {
					return false
				}
				x = bytes.TrimSpace(x[1:])
			}
			if len(y) > 0 {
				if y[0] != ',' {
					return false
				}
				y = bytes.TrimSpace(y[1:])
			}
		}
		return len(x) == 0 && len(y) == 0
	case '"':
		if after[0] != '"' {
			return false
		}
		if bytes.Equal(before, after) {
			return true
		}
		var a, b string
		return json.Unmarshal(before, &a) == nil && json.Unmarshal(after, &b) == nil && a == b
	case 'n', 't', 'f':
		return bytes.Equal(before, after)
	default:
		a, err := segmentNumberRat(string(before))
		if err != nil {
			return false
		}
		b, err := segmentNumberRat(string(after))
		return err == nil && a.Cmp(b) == 0
	}
}

func segmentObjectFields(raw []byte) (map[string][]byte, bool) {
	if len(raw) < 2 || raw[0] != '{' || raw[len(raw)-1] != '}' {
		return nil, false
	}
	fields := map[string][]byte{}
	rest := bytes.TrimSpace(raw[1 : len(raw)-1])
	for len(rest) > 0 {
		key, tail, ok := nextSegmentJSONValue(rest)
		if !ok || len(key) == 0 || key[0] != '"' {
			return nil, false
		}
		var name string
		if json.Unmarshal(key, &name) != nil {
			return nil, false
		}
		tail = bytes.TrimSpace(tail)
		if len(tail) == 0 || tail[0] != ':' {
			return nil, false
		}
		value, tail, ok := nextSegmentJSONValue(tail[1:])
		if !ok {
			return nil, false
		}
		if _, exists := fields[name]; exists {
			return nil, false
		}
		fields[name] = value
		rest = bytes.TrimSpace(tail)
		if len(rest) > 0 {
			if rest[0] != ',' {
				return nil, false
			}
			rest = bytes.TrimSpace(rest[1:])
		}
	}
	return fields, true
}

// nextSegmentJSONValue returns a view into a previously validated document.
func nextSegmentJSONValue(raw []byte) ([]byte, []byte, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, nil, false
	}
	if raw[0] == '"' {
		for i := 1; i < len(raw); i++ {
			if raw[i] == '\\' {
				i++
				continue
			}
			if raw[i] == '"' {
				return raw[:i+1], raw[i+1:], true
			}
		}
		return nil, nil, false
	}
	if raw[0] == '{' || raw[0] == '[' {
		depth := 0
		inString := false
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			if inString {
				if c == '\\' {
					i++
					continue
				}
				if c == '"' {
					inString = false
				}
				continue
			}
			if c == '"' {
				inString = true
				continue
			}
			if c == '{' || c == '[' {
				depth++
			}
			if c == '}' || c == ']' {
				depth--
				if depth == 0 {
					return raw[:i+1], raw[i+1:], true
				}
			}
		}
		return nil, nil, false
	}
	for i, c := range raw {
		if c == ',' || c == '}' || c == ']' || c == ' ' || c == '\n' || c == '\r' || c == '\t' {
			if i == 0 {
				return nil, nil, false
			}
			return raw[:i], raw[i:], true
		}
	}
	return raw, nil, true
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
	const maxSegmentJSONDepth = 64
	var walk func(int) error
	walk = func(depth int) error {
		token, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		if depth >= maxSegmentJSONDepth {
			return fmt.Errorf("segment JSON nesting exceeds %d levels", maxSegmentJSONDepth)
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
				if err := walk(depth + 1); err != nil {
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
				if err := walk(depth + 1); err != nil {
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
	if err := walk(0); err != nil {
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
