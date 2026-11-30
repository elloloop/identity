package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// ReactivateUser moves only a deactivated account to active. Every other
// status is refused with nothing written, since each has its own way back:
// an active account has nothing to undo, one pending parental consent
// leaves by the consent flow, one pending deletion by its owner's sign-in,
// an invited one by accepting its invitation, and a status this server does
// not know is not guessed at.
func TestReactivateUser_OnlyADeactivatedAccount(t *testing.T) {
	for status, want := range map[string]error{
		StatusDeactivated:            nil,
		"DEACTIVATED":                nil,
		"":                           ErrAccountNotDeactivated,
		StatusActive:                 ErrAccountNotDeactivated,
		StatusPendingParentalConsent: ErrParentalConsentRequired,
		StatusPendingDeletion:        ErrAccountNotDeactivated,
		StatusInvited:                ErrAccountNotDeactivated,
		"suspended":                  ErrAccountNotDeactivated,
		"something_new":              ErrAccountNotDeactivated,
	} {
		t.Run("status "+status, func(t *testing.T) {
			db := newFakeDB()
			db.addUser("admin-1", "admin@example.test", "Admin", RoleAdmin, StatusActive)
			db.addUser("target-1", "target@example.test", "Target", RoleMember, status)
			svc := newTestAdminService(db)

			err := svc.ReactivateUser(context.Background(), "admin-1", SessionSignIn{}, "target-1")
			node, _ := db.GetNode(context.Background(), "", "", typeUser, "target-1")
			if want == nil {
				require.NoError(t, err)
				require.Equal(t, StatusActive, pstr(node.Payload, ufStatus))
				return
			}
			require.ErrorIs(t, err, want)
			require.Equal(t, status, pstr(node.Payload, ufStatus), "nothing is written")
		})
	}
}
