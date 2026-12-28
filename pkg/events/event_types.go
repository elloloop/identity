package events

// EventTypes returns the name of every event a listener may ask for, in the order of the constants. The caller owns
// what it gets.
func EventTypes() []string {
	return []string{
		string(EventUserCreated),
		string(EventUserUpdated),
		string(EventUserDeactivated),
		string(EventUserDeleted),
		string(EventUserMerged),
	}
}
