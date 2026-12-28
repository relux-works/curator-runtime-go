package pluginsdk

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

// ErrFrameTooLarge reports that an encoded or received JSON frame exceeded its byte budget.
var ErrFrameTooLarge = errors.New("pluginsdk: json frame exceeds maximum byte budget")

// EncodeBoundedJSON marshals v into compact RFC 8259 UTF-8 JSON without HTML
// or U+2028/U+2029 escaping (matching Rust serde_json/CCJ byte-for-byte) and
// refuses output exceeding maxBytes.
func EncodeBoundedJSON(v any, maxBytes int) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	raw := unescapeGoLineSeparators(bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}))
	if len(raw) > maxBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(raw), maxBytes)
	}
	return raw, nil
}

// EncodeBoundedJSONLine marshals v into a single newline-delimited compact
// RFC 8259 UTF-8 JSON line without HTML or U+2028/U+2029 escaping and refuses
// final framed output (including the trailing '\n') exceeding maxBytes.
func EncodeBoundedJSONLine(v any, maxBytes int) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	raw := unescapeGoLineSeparators(buf.Bytes())
	if len(raw) > maxBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(raw), maxBytes)
	}
	return raw, nil
}

// unescapeGoLineSeparators converts Go encoding/json's JS-compatibility \u2028
// and \u2029 escapes inside JSON string literals back to raw UTF-8 while
// preserving literal \\u2028 / \\u2029 sequences untouched.
func unescapeGoLineSeparators(raw []byte) []byte {
	if !bytes.Contains(raw, []byte(`\u2028`)) && !bytes.Contains(raw, []byte(`\u2029`)) {
		return raw
	}
	out := make([]byte, 0, len(raw))
	inStr := false
	for i := 0; i < len(raw); {
		b := raw[i]
		if !inStr {
			if b == '"' {
				inStr = true
			}
			out = append(out, b)
			i++
			continue
		}
		if b == '"' {
			inStr = false
			out = append(out, b)
			i++
			continue
		}
		if b == '\\' && i+1 < len(raw) {
			if i+6 <= len(raw) && raw[i+1] == 'u' && raw[i+2] == '2' && raw[i+3] == '0' && raw[i+4] == '2' && (raw[i+5] == '8' || raw[i+5] == '9') {
				if raw[i+5] == '8' {
					out = append(out, 0xe2, 0x80, 0xa8)
				} else {
					out = append(out, 0xe2, 0x80, 0xa9)
				}
				i += 6
				continue
			}
			out = append(out, b, raw[i+1])
			i += 2
			continue
		}
		out = append(out, b)
		i++
	}
	return out
}

// DecodeStrictJSON enforces UTF-8 validity, byte budget, nesting depth,
// subprocess token budget (MaxJSONTokens), recursive duplicate-key rejection,
// trailing-token rejection, exact case-sensitive struct field spelling, and
// DisallowUnknownFields before populating dst.
func DecodeStrictJSON(raw []byte, maxBytes int, dst any) error {
	return DecodeStrictJSONWithTokenLimit(raw, maxBytes, MaxJSONTokens, dst)
}

// DecodeStrictJSONWithTokenLimit enforces DecodeStrictJSON invariants using an
// explicit token cap (used by disk config parsing where non-plugin sections
// such as "ui" may legitimately exceed the subprocess 16,384-token frame cap).
func DecodeStrictJSONWithTokenLimit(raw []byte, maxBytes, maxTokens int, dst any) error {
	if len(raw) == 0 || len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("pluginsdk: empty JSON frame")
	}
	if len(raw) > maxBytes {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(raw), maxBytes)
	}
	if !utf8.Valid(raw) {
		return errors.New("pluginsdk: invalid UTF-8 in JSON frame")
	}
	tree, err := parseUniqueStrictValue(raw, maxTokens)
	if err != nil {
		return err
	}
	if _, ok := tree.(map[string]any); !ok {
		return errors.New("pluginsdk: root JSON value must be an object")
	}
	if dst == nil {
		return nil
	}
	rv := reflect.ValueOf(dst)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return errors.New("pluginsdk: dst must be a non-nil pointer")
	}
	if err := checkExactCaseAndNulls(tree, rv.Elem().Type()); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("pluginsdk: trailing JSON tokens")
	}
	return nil
}

// parseUniqueStrictValue walks the full JSON token stream, rejecting duplicate
// keys at every nesting level, depth > MaxJSONDepth, tokens > maxTokens,
// and trailing tokens.
func parseUniqueStrictValue(raw []byte, maxTokens int) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tokens := 0
	val, err := decodeStrictToken(dec, 0, &tokens, maxTokens)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("pluginsdk: trailing JSON tokens")
	}
	return val, nil
}

func decodeStrictToken(dec *json.Decoder, depth int, tokens *int, maxTokens int) (any, error) {
	if depth > MaxJSONDepth {
		return nil, errors.New("pluginsdk: JSON nesting depth exceeds limit")
	}
	*tokens++
	if *tokens > maxTokens {
		return nil, errors.New("pluginsdk: JSON token count exceeds limit")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := map[string]any{}
		for dec.More() {
			*tokens++
			if *tokens > maxTokens {
				return nil, errors.New("pluginsdk: JSON token count exceeds limit")
			}
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, errors.New("pluginsdk: expected string key in JSON object")
			}
			if _, dup := obj[key]; dup {
				return nil, fmt.Errorf("pluginsdk: duplicate JSON key %q", key)
			}
			val, err := decodeStrictToken(dec, depth+1, tokens, maxTokens)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return nil, errors.New("pluginsdk: malformed JSON object")
		}
		return obj, nil
	case '[':
		arr := []any{}
		for dec.More() {
			elem, err := decodeStrictToken(dec, depth+1, tokens, maxTokens)
			if err != nil {
				return nil, err
			}
			arr = append(arr, elem)
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return nil, errors.New("pluginsdk: malformed JSON array")
		}
		return arr, nil
	default:
		return nil, errors.New("pluginsdk: unexpected JSON delimiter")
	}
}

var rawMessageType = reflect.TypeOf(json.RawMessage(nil))

// checkExactCaseAndNulls prevents encoding/json's case-insensitive field
// matching ("Op" matching "op") and rejects explicit JSON null for non-pointer
// required struct fields.
func checkExactCaseAndNulls(val any, t reflect.Type) error {
	if t == rawMessageType || t.Kind() == reflect.Interface {
		return nil
	}
	if val == nil {
		// Neither v1 plugin schema admits null for typed fields.
		return fmt.Errorf("pluginsdk: unexpected null value")
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		obj, ok := val.(map[string]any)
		if !ok {
			return fmt.Errorf("pluginsdk: expected JSON object for %s", t.Name())
		}
		fields := map[string]reflect.Type{}
		nonEmpty := map[string]bool{}
		var required []string
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			tag := f.Tag.Get("json")
			if tag == "-" {
				continue
			}
			name, opts, _ := strings.Cut(tag, ",")
			if name == "" {
				name = f.Name
			}
			fields[name] = f.Type
			if f.Tag.Get("schema") == "nonempty" {
				nonEmpty[name] = true
			}
			hasOmitEmpty := false
			for _, opt := range strings.Split(opts, ",") {
				if opt == "omitempty" {
					hasOmitEmpty = true
					break
				}
			}
			if !hasOmitEmpty {
				required = append(required, name)
			}
		}
		for k, child := range obj {
			ft, ok := fields[k]
			if !ok {
				return fmt.Errorf("pluginsdk: unknown or mis-cased JSON key %q", k)
			}
			if nonEmpty[k] {
				if s, isStr := child.(string); isStr && s == "" {
					return fmt.Errorf("pluginsdk: field %q must not be empty when present", k)
				}
			}
			if err := checkExactCaseAndNulls(child, ft); err != nil {
				return err
			}
		}
		for _, reqName := range required {
			if _, present := obj[reqName]; !present {
				return fmt.Errorf("pluginsdk: missing required JSON key %q", reqName)
			}
		}
	case reflect.Slice:
		arr, ok := val.([]any)
		if !ok {
			return errors.New("pluginsdk: expected JSON array")
		}
		for _, elem := range arr {
			if err := checkExactCaseAndNulls(elem, t.Elem()); err != nil {
				return err
			}
		}
	case reflect.Map:
		obj, ok := val.(map[string]any)
		if !ok {
			return errors.New("pluginsdk: expected JSON map object")
		}
		for _, child := range obj {
			if err := checkExactCaseAndNulls(child, t.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}
