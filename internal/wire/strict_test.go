package wire

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// jsonDepth is how deep the JSON of a value of type t nests at most.
func jsonDepth(t reflect.Type) int {
	switch t.Kind() {
	case reflect.Pointer:
		return jsonDepth(t.Elem())
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return 0 // a base64 string on the wire
		}
		return 1 + jsonDepth(t.Elem())
	case reflect.Struct:
		deepest := 0
		for i := range t.NumField() {
			deepest = max(deepest, jsonDepth(t.Field(i).Type))
		}
		return 1 + deepest
	}
	return 0
}

// nested is a well-formed document for a body with the scalar field name, whose value is a further
// depth-1 levels of arrays or objects.
func nested(name string, depth int, object bool) []byte {
	open, inner, end := "[", "0", "]"
	if object {
		open, end = `{"a":`, "}"
	}
	return []byte(`{"` + name + `":` + strings.Repeat(open, depth-1) + inner + strings.Repeat(end, depth-1) + "}")
}

// TestStrictDecodeRefusesDeepNesting: the key check walks a body before anything else looks at it, so it
// stops at maxNesting itself instead of leaning on a limit inside the standard library. The limit leaves
// room above the deepest body the relay takes.
func TestStrictDecodeRefusesDeepNesting(t *testing.T) {
	deepest := 0
	for _, v := range []any{PushBody{}, BindBody{}, RegisterBody{}, UnbindBody{}, ChallengeBody{}, LAConsentBody{}, ReceiptsBody{}, WalletSignBody{}, WalletNotifyBody{}} {
		deepest = max(deepest, jsonDepth(reflect.TypeOf(v)))
	}
	if deepest < 5 {
		t.Fatalf("deepest body nests %d levels; a push item with an activity statement has 5, the count is broken", deepest)
	}
	if maxNesting < 2*deepest {
		t.Fatalf("maxNesting %d leaves too little room above the deepest body (%d levels)", maxNesting, deepest)
	}
	for _, object := range []bool{false, true} {
		if err := exactKeys(nested("token", maxNesting, object), BindBody{}); err != nil {
			t.Errorf("objects %v: %d levels refused by the key check: %v", object, maxNesting, err)
		}
		for _, depth := range []int{maxNesting + 1, 5000} {
			if err := exactKeys(nested("token", depth, object), BindBody{}); !errors.Is(err, ErrInvalid) {
				t.Errorf("objects %v: %d levels: %v, want ErrInvalid", object, depth, err)
			}
		}
	}
}
