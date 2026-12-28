package identity

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
)

// ChangesBetween says what each setting was and is that differs between two states of one thing, in the order of the
// alphabet. Settings are named as in the contract, and one that is not there has no value. Those in unshown are listed
// without values: a secret, a key or an address, of which only that it changed is told.
func ChangesBetween(was, now map[string]any, unshown ...string) ([]AuditChange, error) {
	names := slices.Concat(slices.Collect(maps.Keys(was)), slices.Collect(maps.Keys(now)))
	slices.Sort(names)
	var changes []AuditChange
	for _, name := range slices.Compact(names) {
		before, had := was[name]
		after, has := now[name]
		if had == has && reflect.DeepEqual(before, after) {
			continue
		}
		changed := AuditChange{Field: name}
		if !slices.Contains(unshown, name) {
			var err error
			if changed.Was, err = settingJSON(before, had); err != nil {
				return nil, fmt.Errorf("writing what %s was: %w", name, err)
			}
			if changed.Now, err = settingJSON(after, has); err != nil {
				return nil, fmt.Errorf("writing what %s is: %w", name, err)
			}
		}
		changes = append(changes, changed)
	}
	return changes, nil
}

// settingJSON writes the value of a setting, and nothing for one that is not there. A list with nothing in it is an
// empty list, and no null.
func settingJSON(value any, there bool) (json.RawMessage, error) {
	if !there {
		return nil, nil
	}
	if list, isList := value.([]string); isList && len(list) == 0 {
		value = []string{}
	}
	return json.Marshal(value)
}
