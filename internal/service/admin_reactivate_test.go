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

// The write that reactivates holds only while the account is as it was read.
// A writer that lands between the read and the write (a deletion scheduled,
// a merge) is not undone: the reactivation is refused with the account left
// as that writer set it.
func TestReactivateUser_RefusesWhenTheAccountChangedSinceItWasRead(t *testing.T) {
	for name, change := range map[string]map[string]any{
		"a deletion is scheduled": {ufStatus: StatusPendingDeletion},
		"the account is merged":   {ufMergedInto: "survivor-1"},
	} {
		t.Run(name, func(t *testing.T) {
			db := newFakeDB()
			db.addUser("admin-1", "admin@example.test", "Admin", RoleAdmin, StatusActive)
			db.addUser("target-1", "target@example.test", "Target", RoleMember, StatusDeactivated)
			db.beforeExecute = func() {
				db.beforeExecute = nil
				db.mu.Lock()
				defer db.mu.Unlock()
				for k, v := range change {
					db.nodes["target-1"].Payload[k] = v
				}
			}
			svc := newTestAdminService(db)

			err := svc.ReactivateUser(context.Background(), "admin-1", SessionSignIn{}, "target-1")

			require.ErrorIs(t, err, ErrAccountNotDeactivated)
			node, _ := db.GetNode(context.Background(), "", "", typeUser, "target-1")
			for k, v := range change {
				require.Equal(t, v, node.Payload[k], "the concurrent change stands")
			}
			require.NotEqual(t, StatusActive, pstr(node.Payload, ufStatus), "the account is not reactivated")
		})
	}
}
