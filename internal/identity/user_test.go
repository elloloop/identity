package identity

import "testing"

func TestIsActiveStatus(t *testing.T) {
	for _, tc := range []struct {
		status string
		want   bool
	}{
		{"", true},
		{StatusActive, true},
		{"ACTIVE", true},
		{" active", false},
		{"active ", false},
		{" Active ", false},
		{" ", false},
		{StatusInvited, false},
		{StatusDeactivated, false},
		{"suspended", false},
		{StatusPendingDeletion, false},
		{StatusPendingParentalConsent, false},
	} {
		if got := IsActiveStatus(tc.status); got != tc.want {
			t.Errorf("IsActiveStatus(%q) = %v, want %v", tc.status, got, tc.want)
		}
	}
}
