package events

import "testing"

func TestEventType_Valid(t *testing.T) {
	for _, ty := range []EventType{EventUserCreated, EventUserUpdated, EventUserDeactivated, EventUserDeleted, EventUserMerged} {
		if !ty.Valid() {
			t.Errorf("%q should be valid", ty)
		}
	}
	if EventType("nope").Valid() {
		t.Error("unknown type should be invalid")
	}
}
