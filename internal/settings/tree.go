package settings

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// A tree is a JSON object as maps by name, in which the path of a Row leads to a value.

// jsonName is the name a field has in a configuration.
func jsonName(field reflect.StructField) string {
	name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
	return name
}

// fieldNamed finds the field the decoder puts a key in, which takes a name in whatever capitals.
func fieldNamed(t reflect.Type, key string) (reflect.StructField, bool) {
	for field := range t.Fields() {
		if strings.EqualFold(jsonName(field), key) {
			return field, true
		}
	}
	return reflect.StructField{}, false
}

// eachKey calls see for every key of an object in the order they are written, also for one that is there twice. A
// value that is no object has none.
func eachKey(raw json.RawMessage, see func(key string, value json.RawMessage) error) error {
	if len(raw) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	start, err := decoder.Token()
	if err != nil {
		return err
	}
	if start != json.Delim('{') {
		return nil
	}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return err
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		if err := see(key.(string), value); err != nil {
			return err
		}
	}
	return nil
}

// stray is a key this server has no setting for: one that is misspelt, or one a newer server wrote.
type stray struct {
	path  string
	value json.RawMessage
}

func (s stray) refused(why refusal.Reason) error {
	return identity.Refuse(connect.CodeInvalidArgument, why, s.path+" is no setting.")
}

// same reports whether other is this key with this value, however the value is written.
func (s stray) same(other stray) bool {
	mine, mineErr := plainValue(s.value)
	theirs, theirsErr := plainValue(other.value)
	return s.path == other.path && mineErr == nil && theirsErr == nil && reflect.DeepEqual(mine, theirs)
}

// straysOf returns the keys t has no field for, in the order they are written. It refuses a key of t that is there
// twice in whatever capitals, as the decoder would take the last. It looks into the objects of t, and not into a field
// kept as JSON.
func straysOf(raw json.RawMessage, path string, t reflect.Type) ([]stray, error) {
	var strays []stray
	seen := map[string]bool{}
	err := eachKey(raw, func(key string, value json.RawMessage) error {
		field, known := fieldNamed(t, key)
		if !known {
			strays = append(strays, stray{path: path + "." + key, value: value})
			return nil
		}
		name := path + "." + jsonName(field)
		if seen[name] {
			return invalid(name + " is there twice.")
		}
		seen[name] = true
		if field.Type.Kind() != reflect.Struct {
			return nil
		}
		within, err := straysOf(value, name, field.Type)
		strays = append(strays, within...)
		return err
	})
	return strays, err
}

// written is the tree of what an object says, under the names of t whatever the capitals. What it leaves out is not in
// it, and neither is a key t has no field for.
func written(raw json.RawMessage, t reflect.Type) (map[string]any, error) {
	tree := map[string]any{}
	err := eachKey(raw, func(key string, value json.RawMessage) error {
		field, known := fieldNamed(t, key)
		if !known {
			return nil
		}
		if field.Type.Kind() == reflect.Struct {
			group, err := written(value, field.Type)
			tree[jsonName(field)] = group
			return err
		}
		plain, err := plainValue(value)
		tree[jsonName(field)] = plain
		return err
	})
	return tree, err
}

// plainValue decodes any JSON, and keeps each number as it is written.
func plainValue(raw json.RawMessage) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	err := decoder.Decode(&value)
	return value, err
}

// everyField is the tree of a struct with no field left out: one with omitempty that is at its zero is a setting too.
// A list that is nil is an empty one.
func everyField(section reflect.Value) map[string]any {
	tree := map[string]any{}
	for field, value := range section.Fields() {
		switch {
		case value.Kind() == reflect.Struct:
			tree[jsonName(field)] = everyField(value)
		case value.Kind() == reflect.Slice && value.IsNil():
			tree[jsonName(field)] = reflect.MakeSlice(value.Type(), 0, 0).Interface()
		default:
			tree[jsonName(field)] = value.Interface()
		}
	}
	return tree
}

// settingsTree is the tree of both sections with every setting in it. It says whether the default rule could be read:
// where it could not, the rest is there without it.
func settingsTree(s Sections) (map[string]any, bool) {
	ways := everyField(reflect.ValueOf(s.Ways))
	delete(ways, ruleName)
	shape, err := readShape(s.Ways.DefaultRule)
	if err == nil {
		ways[ruleName] = everyField(reflect.ValueOf(shape))
	}
	return map[string]any{sectionWays: ways, sectionLook: everyField(reflect.ValueOf(s.Look))}, err == nil
}

// valueAt follows a path through a tree to a setting. A group of settings is none.
func valueAt(tree map[string]any, path string) (any, bool) {
	var value any = tree
	for name := range strings.SplitSeq(path, ".") {
		group, is := value.(map[string]any)
		if !is {
			return nil, false
		}
		if value, is = group[name]; !is {
			return nil, false
		}
	}
	_, isGroup := value.(map[string]any)
	return value, !isGroup
}
