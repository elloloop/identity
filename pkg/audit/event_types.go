package audit

import "slices"

// EventTypes returns the name of every event the audit log may hold, sorted, so a screen that lists them shows the same
// order each time. The caller owns what it gets.
func EventTypes() []string {
	names := make([]string, 0, len(validEventTypes))
	for eventType := range validEventTypes {
		names = append(names, string(eventType))
	}
	slices.Sort(names)
	return names
}
