package family

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// secondChange is the mail that tells a guardian what another one did to a child's account.
func secondChange(userID, what, guardian, child string) secondMail {
	return secondMail{
		Kind: "child_changed", To: userID,
		Fields: map[string]string{"what": what, "guardian": guardian, "child": child},
	}
}

// guardianChanges are the calls that change a child's account, with what the other guardians read of each. again says
// that a second one changes nothing.
var guardianChanges = map[string]struct {
	what  string
	ready func(b *secondBench) // What Robin's account needs before.
	again bool
	call  func(ctx context.Context, s *Service, childID string) error
}{
	"a new password": {what: "child_password_set", call: func(ctx context.Context, s *Service, childID string) error {
		return s.SetPassword(ctx, childID, childrenOther, guardRight)
	}},
	"a new username": {
		what: "child_username_changed", again: true,
		ready: func(b *secondBench) { b.name(b.robin, identity.KindUsername, "robin") },
		call: func(ctx context.Context, s *Service, childID string) error {
			_, err := s.SetUsername(ctx, childID, "robin.park", guardRight)
			return err
		},
	},
	"switched off": {what: "child_switched_off", again: true, call: func(ctx context.Context, s *Service, childID string) error {
		return s.Deactivate(ctx, childID, "", guardRight)
	}},
	"switched on": {
		what: "child_switched_on", again: true,
		ready: func(b *secondBench) { b.turn(b.robin, identity.StatusDeactivated) },
		call: func(ctx context.Context, s *Service, childID string) error {
			return s.Reactivate(ctx, childID, guardRight)
		},
	},
	"its passkeys taken off": {what: "child_passkeys_reset", call: func(ctx context.Context, s *Service, childID string) error {
		_, _, err := s.ResetPasskeys(ctx, childID, guardRight)
		return err
	}},
	"deleted": {what: "child_deleted", again: true, call: func(ctx context.Context, s *Service, childID string) error {
		return s.DeleteChild(ctx, childID, guardRight)
	}},
}

func TestTheOtherGuardiansAreTold(t *testing.T) {
	t.Parallel()

	t.Run("each change has a case here", func(t *testing.T) {
		t.Parallel()
		told := map[string]bool{}
		for _, a := range []action{
			createChild, grantConsent, viewChild, setPassword, setUsername, revokeSessions, deactivate, reactivate, deleteChild, resetPasskeys,
			inviteGuardian, cancelInvitation, acceptInvitation, removeGuardian,
		} {
			if a.told != "" {
				told[a.told] = true
			}
		}
		for _, change := range guardianChanges {
			assert.True(t, told[change.what], change.what)
			delete(told, change.what)
		}
		assert.Empty(t, told)
	})

	for name, tt := range guardianChanges {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, sam, lee := secondHome(t)
			if tt.ready != nil {
				tt.ready(b)
			}
			require.NoError(t, tt.call(b.as(sam), b.Service, b.robin))
			assert.ElementsMatch(t, []secondMail{
				secondChange(b.pat, tt.what, "sam", "robin"), secondChange(lee, tt.what, "sam", "robin"),
			}, b.mails.took(), "whoever did it knows")

			require.NoError(t, tt.call(b.as(sam), b.Service, b.robin))
			if tt.again {
				assert.Empty(t, b.mails.took(), "the second time nothing changed")
			} else {
				assert.Len(t, b.mails.took(), 2)
			}
		})

		t.Run(name+", and they cannot be told", func(t *testing.T) {
			t.Parallel()
			b, sam, _ := secondHome(t)
			if tt.ready != nil {
				tt.ready(b)
			}
			before := b.everyRow()
			b.mails.untold = errors.New("news cannot be kept")
			require.ErrorIs(t, tt.call(b.as(sam), b.Service, b.robin), b.mails.untold)
			assert.Equal(t, before, b.everyRow(), "nobody changes a child's account without the others hearing of it")
		})
	}

	t.Run("what changes nothing about the account is not told", func(t *testing.T) {
		t.Parallel()
		b, sam, _ := secondHome(t)
		_, err := b.Child(b.as(sam), b.robin, guardRight)
		require.NoError(t, err)
		b.session(b.robin)
		require.NoError(t, b.RevokeSessions(b.as(sam), b.robin, guardRight))
		require.Error(t, b.SetPassword(b.as(sam), b.robin, childrenOther, StepUp{Password: "a guess"}))
		assert.Empty(t, b.mails.took())
	})

	t.Run("a child with one guardian", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		require.NoError(t, b.Deactivate(b.as(b.pat), b.robin, "", guardRight))
		assert.Empty(t, b.mails.took())
	})
}
