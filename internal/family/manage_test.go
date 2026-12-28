package family

import (
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/agegate"
)

// childrenOther is the password a guardian chooses in place of the first.
const childrenOther = "9 Silver Spoons!"

// errChildrenShut is what somebody hears who signs in to an account that is not on.
var errChildrenShut = errors.New("the account cannot be signed in to")

// childrenCalls is everything a guardian does with a child there is.
var childrenCalls = map[string]struct {
	act  action
	call func(ctx context.Context, s *Service, childID string, given StepUp) error
}{
	"look": {viewChild, func(ctx context.Context, s *Service, childID string, given StepUp) error {
		_, err := s.Child(ctx, childID, given)
		return err
	}},
	"set a password": {setPassword, func(ctx context.Context, s *Service, childID string, given StepUp) error {
		return s.SetPassword(ctx, childID, childrenOther, given)
	}},
	"rename": {setUsername, func(ctx context.Context, s *Service, childID string, given StepUp) error {
		_, err := s.SetUsername(ctx, childID, "robin.park", given)
		return err
	}},
	"sign out": {revokeSessions, func(ctx context.Context, s *Service, childID string, given StepUp) error {
		return s.RevokeSessions(ctx, childID, given)
	}},
	"switch off": {deactivate, func(ctx context.Context, s *Service, childID string, given StepUp) error {
		return s.Deactivate(ctx, childID, "", given)
	}},
	"switch on": {reactivate, func(ctx context.Context, s *Service, childID string, given StepUp) error {
		return s.Reactivate(ctx, childID, given)
	}},
	"delete": {deleteChild, func(ctx context.Context, s *Service, childID string, given StepUp) error {
		return s.DeleteChild(ctx, childID, given)
	}},
}

// childrenDid is the line of an action that was done.
func childrenDid(a action, by, childID string, details map[string]any) guardLine {
	if details == nil {
		details = map[string]any{}
	}
	return guardLine{Event: a.audit, By: by, Of: childID, Success: true, Details: details}
}

// signIn opens a session as signing in does: it holds the account, and is told whether that is on.
func (b *childrenBench) signIn(ctx context.Context, userID string) error {
	return b.DB.InTx(ctx, func(ctx context.Context) error {
		open, err := b.sessions.HoldAccount(ctx, userID)
		if err != nil {
			return err
		}
		if !open {
			return errChildrenShut
		}
		if err := b.opened(ctx, userID); err != nil {
			return err
		}
		return guardPause(ctx)
	})
}

// passkey puts a passkey on an account.
func (b *childrenBench) passkey(userID string) {
	b.t.Helper()
	id := identity.NewID()
	added, err := store.NewPasskeys(b.DB).Insert(b.ctx, store.Passkey{
		ID: id, ProjectID: b.project, CredentialID: id, UserID: userID, PublicKey: "key", DeviceName: "a tablet", CreatedAtMs: guardNow,
	})
	require.NoError(b.t, err)
	require.True(b.t, added)
}

// passkeys is how many passkeys an account has.
func (b *childrenBench) passkeys(userID string) int {
	b.t.Helper()
	held, err := store.NewPasskeys(b.DB).Of(b.ctx, userID)
	require.NoError(b.t, err)
	return len(held)
}

// belongs gives an account a place in a company by its username.
func (b *childrenBench) belongs(tenantID, userID string) {
	b.t.Helper()
	_, err := b.members.Join(b.ctx, identity.NewPlace{
		TenantID: tenantID, UserID: userID, IdentifierID: b.username(userID).ID, Source: identity.ByAdding, Role: identity.RoleMember,
	})
	require.NoError(b.t, err)
}

// said returns the ids of the accounts that a line of the log is about, once for each line.
func (b *childrenBench) said(what string) []string {
	var of []string
	for _, line := range b.logs.FilterMessage(what).All() {
		if id, ok := line.ContextMap()["user_id"].(string); ok {
			of = append(of, id)
		}
	}
	return of
}

func TestEachCallAsksWhoCalls(t *testing.T) {
	t.Parallel()
	for name, tc := range childrenCalls {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newChildrenBench(t)
			pat, sam := b.adult("pat"), b.adult("sam")
			robin := b.child(pat, "robin")
			b.session(robin)
			before, rows := b.user(robin), b.rows()

			guardRefused(t, tc.call(b.as(sam), b.Service, robin, guardRight), connect.CodePermissionDenied, refusal.NotGuardian)
			assert.Equal(t, []guardLine{guardNo(tc.act, sam, robin, "not_guardian")}, b.took(), "a child that is not theirs")

			guardRefused(t, tc.call(b.as(pat), b.Service, "nobody", guardRight), connect.CodePermissionDenied, refusal.NotGuardian)
			assert.Equal(t, []guardLine{guardNo(tc.act, pat, "nobody", "not_guardian")}, b.took(), "one that never was is refused alike")

			guardRefused(t, tc.call(b.as(pat), b.Service, robin, StepUp{Password: "a guess"}),
				connect.CodeUnauthenticated, refusal.GuardianStepUpFailed)
			assert.Equal(t, []guardLine{guardNo(tc.act, pat, robin, "step_up")}, b.took())

			guardRefused(t, tc.call(b.as(pat), b.Service, " ", guardRight), connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
			assert.Empty(t, b.took())

			b.audits.fails = errGuard
			err := tc.call(b.as(pat), b.Service, robin, guardRight)
			guardFault(t, err)
			require.ErrorIs(t, err, errGuard)
			b.audits.fails = nil

			assert.Equal(t, before, b.user(robin), "what cannot be put on the audit list is not done")
			assert.Equal(t, rows, b.rows())
			assert.Equal(t, 1, b.live(robin))
			assert.Empty(t, b.ends.told)
		})
	}
}

func TestChild(t *testing.T) {
	t.Parallel()
	b := newChildrenBench(t)
	pat, sam := b.adult("pat"), b.adult("sam")
	robin := b.account("robin", 14, identity.StatusDeactivated, func(u *identity.User) {
		u.Name, u.AvatarURL, u.PasswordHash = "Robin Park", childrenPicture, childrenHash(childrenPassword)
	})
	b.name(robin, identity.KindUsername, "robin")
	b.name(robin, identity.KindEmail, "robin@acme.example")
	b.consent(pat, robin)

	got, err := b.Child(b.as(pat), " "+robin+" ", guardRight)
	require.NoError(t, err)
	want := *b.user(robin)
	want.AgeBand, want.IsMinor = string(agegate.BandTeen), true
	assert.Equal(t, want, got)
	assert.Equal(t, "Robin Park", got.Name)
	assert.Equal(t, "robin", got.Username)
	assert.Equal(t, "robin@acme.example", got.Email)
	assert.Equal(t, childrenPicture, got.AvatarURL)
	assert.Equal(t, guardBorn(14), got.DateOfBirthMs)
	assert.Equal(t, identity.StatusDeactivated, got.Status, "one that is off can be looked at")
	assert.Equal(t, []guardLine{childrenDid(viewChild, pat, robin, nil)}, b.took())

	got, err = b.Child(b.as(sam), robin, guardRight)
	guardRefused(t, err, connect.CodePermissionDenied, refusal.NotGuardian)
	assert.Zero(t, got)

	b.settings.fails = errGuard
	got, err = b.Child(b.as(pat), robin, guardRight)
	guardFault(t, err)
	assert.Zero(t, got)
}

func TestSetPassword(t *testing.T) {
	t.Parallel()

	t.Run("a new one", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		robin := b.child(pat, "robin")
		b.session(robin)
		b.session(robin)
		b.passkey(robin)
		require.True(t, b.lets(robin, childrenPassword))

		require.NoError(t, b.SetPassword(b.as(pat), robin, childrenOther, guardRight))
		assert.True(t, b.lets(robin, childrenOther))
		assert.False(t, b.lets(robin, childrenPassword))
		assert.Zero(t, b.live(robin))
		assert.Equal(t, []guardEnd{{UserID: robin, Why: "password_changed", By: pat, Sessions: 2}}, b.ends.told)
		assert.Equal(t, 1, b.passkeys(robin), "a passkey is the child's and stays")
		assert.Equal(t, []guardLine{childrenDid(setPassword, pat, robin, nil)}, b.took())
		assert.Equal(t, []string{robin}, b.said("child_password_set"))
	})

	t.Run("one that is locked opens", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		robin := b.child(pat, "robin")
		_, err := b.users.CountWrong(b.ctx, robin, 1, guardNow+guardDay, guardNow)
		require.NoError(t, err)
		require.False(t, b.lets(robin, childrenPassword))

		require.NoError(t, b.SetPassword(b.as(pat), robin, childrenOther, guardRight))
		assert.True(t, b.lets(robin, childrenOther))
	})

	t.Run("one that has only a passkey", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		robin := b.account("robin", 9, identity.StatusActive)
		b.consent(pat, robin)
		b.passkey(robin)
		require.NoError(t, b.SetPassword(b.as(pat), robin, childrenOther, guardRight))
		assert.True(t, b.lets(robin, childrenOther))
		assert.Equal(t, 1, b.passkeys(robin))
	})

	t.Run("one that is off stays off", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		robin := b.child(pat, "robin")
		b.turn(robin, identity.StatusDeactivated)
		require.NoError(t, b.SetPassword(b.as(pat), robin, childrenOther, guardRight))
		assert.Equal(t, identity.StatusDeactivated, b.status(robin))
	})

	t.Run("too weak", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		robin := b.child(pat, "robin.park")
		b.session(robin)
		for _, weak := range []string{"", "kites", "robin.park"} {
			guardRefused(t, b.SetPassword(b.as(pat), robin, weak, guardRight), connect.CodeInvalidArgument, refusal.PasswordTooWeak)
		}
		assert.True(t, b.lets(robin, childrenPassword))
		assert.Equal(t, 1, b.live(robin))
		assert.Empty(t, b.took())
	})

	t.Run("faults", func(t *testing.T) {
		t.Parallel()
		for name, world := range map[string]func(b *childrenBench){
			"it cannot be hashed":     func(b *childrenBench) { b.creds.hashFails = errGuard },
			"it cannot be kept":       func(b *childrenBench) { b.creds.setFail = errGuard },
			"the sessions cannot end": func(b *childrenBench) { b.ends.fails = errGuard },
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := newChildrenBench(t)
				pat := b.adult("pat")
				robin := b.child(pat, "robin")
				b.session(robin)
				world(b)
				err := b.SetPassword(b.as(pat), robin, childrenOther, guardRight)
				guardFault(t, err)
				require.ErrorIs(t, err, errGuard)
				assert.NotContains(t, err.Error(), childrenOther)
				assert.True(t, b.lets(robin, childrenPassword))
				assert.Equal(t, 1, b.live(robin))
				assert.Empty(t, b.took())
				assert.Empty(t, b.said("child_password_set"))
			})
		}
	})
}

func TestSetUsername(t *testing.T) {
	t.Parallel()

	t.Run("a new one", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat, family := b.adult("pat"), b.company("family")
		robin := b.child(pat, "robin")
		b.belongs(family, robin)
		b.session(robin)
		before := b.username(robin)

		got, err := b.SetUsername(b.as(pat), robin, "  Robin.Park ", guardRight)
		require.NoError(t, err)
		assert.Equal(t, "robin.park", got.Username)
		assert.Equal(t, string(agegate.BandChild), got.AgeBand)
		after := b.username(robin)
		assert.Equal(t, "robin.park", after.Value)
		assert.Equal(t, before.ID, after.ID, "it is the same identifier")
		place := b.place(family, robin)
		require.NotNil(t, place)
		assert.Equal(t, after.ID, place.IdentifierID)
		assert.Equal(t, 1, b.live(robin), "the child stays signed in")
		assert.Equal(t, []guardLine{
			childrenDid(setUsername, pat, robin, map[string]any{"previous_username": "robin", "username": "robin.park"}),
		}, b.took())
		assert.Equal(t, []string{robin}, b.said("child_renamed"))

		other, err := b.send(pat, "", childrenRobin())
		require.NoError(t, err, "the name it had is free")
		assert.Equal(t, "robin", other.Child.Username)
	})

	t.Run("the one it has", func(t *testing.T) {
		t.Parallel()
		for now, typed := range map[string]string{"robin": "robin", "robin.park": " ROBIN.Park ", "ro": "ro", childrenKept: "Admin"} {
			b := newChildrenBench(t)
			pat := b.adult("pat")
			robin := b.child(pat, now)
			got, err := b.SetUsername(b.as(pat), robin, typed, guardRight)
			require.NoError(t, err, "%s: nobody has to give up a name for a rule that came later", now)
			assert.Equal(t, now, got.Username)
			assert.Equal(t, []guardLine{
				childrenDid(setUsername, pat, robin, map[string]any{"username": now, "unchanged": true}),
			}, b.took())
			assert.Empty(t, b.said("child_renamed"))
		}
	})

	t.Run("the first one", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		robin := b.account("robin", 9, identity.StatusActive)
		b.name(robin, identity.KindEmail, "robin@acme.example")
		b.consent(pat, robin)
		got, err := b.SetUsername(b.as(pat), robin, "Robin", guardRight)
		require.NoError(t, err)
		assert.Equal(t, "robin", got.Username)
		assert.Equal(t, "robin@acme.example", got.Email, "it is one more name")
		assert.Equal(t, "robin", b.username(robin).Value)
		assert.Equal(t, []guardLine{
			childrenDid(setUsername, pat, robin, map[string]any{"previous_username": "", "username": "robin"}),
		}, b.took())
	})

	t.Run("one that is switched off", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		robin, alex := b.child(pat, "robin"), b.account("alex", 9, identity.StatusDeactivated)
		b.turn(robin, identity.StatusDeactivated)
		b.consent(pat, alex)

		got, err := b.SetUsername(b.as(pat), robin, "robin.park", guardRight)
		require.NoError(t, err, "the name it has may change")
		assert.Equal(t, "robin.park", got.Username)
		assert.Equal(t, identity.StatusDeactivated, b.status(robin))
		b.took()

		_, err = b.SetUsername(b.as(pat), alex, "alex", guardRight)
		guardRefused(t, err, connect.CodeFailedPrecondition, refusal.ChildStatusUnsuited)
		assert.Equal(t, []guardLine{guardNo(setUsername, pat, alex, "child_status")}, b.took())
		assert.Equal(t, identity.StatusDeactivated, b.status(alex))
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		robin, alex := b.child(pat, "robin"), b.child(pat, "alex")
		for _, typed := range []string{"", "  ", childrenKept, "robin park", "robin@acme.example"} {
			_, err := b.SetUsername(b.as(pat), robin, typed, guardRight)
			guardRefused(t, err, connect.CodeInvalidArgument, refusal.UsernameInvalid)
		}
		assert.Empty(t, b.took(), "a mistake in the request is no try at the account")

		got, err := b.SetUsername(b.as(pat), robin, "Alex", guardRight)
		guardRefused(t, err, connect.CodeAlreadyExists, refusal.UsernameTaken)
		assert.Zero(t, got)
		assert.Equal(t, []guardLine{guardNo(setUsername, pat, robin, "duplicate_username")}, b.took())

		nameless := b.account("sasha", 9, identity.StatusActive)
		b.consent(pat, nameless)
		_, err = b.SetUsername(b.as(pat), nameless, "alex", guardRight)
		guardRefused(t, err, connect.CodeAlreadyExists, refusal.UsernameTaken)

		assert.Equal(t, "robin", b.username(robin).Value)
		assert.Equal(t, "alex", b.username(alex).Value)
		assert.Empty(t, b.said("child_renamed"))
	})

	t.Run("two at once want one", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t, guardConns)
		pat, sam := b.adult("pat"), b.adult("sam")
		robin, alex := b.child(pat, "robin"), b.child(sam, "alex")
		rename := func(guardianID, childID string) func() error {
			return func() error {
				_, err := b.SetUsername(b.as(guardianID), childID, "sky.blue", guardRight)
				return err
			}
		}
		errs := guardAtOnce(rename(pat, robin), rename(sam, alex))
		names := []string{b.username(robin).Value, b.username(alex).Value}
		if errs[0] == nil {
			guardRefused(t, errs[1], connect.CodeAlreadyExists, refusal.UsernameTaken)
			assert.Equal(t, []string{"sky.blue", "alex"}, names)
			return
		}
		guardRefused(t, errs[0], connect.CodeAlreadyExists, refusal.UsernameTaken)
		require.NoError(t, errs[1])
		assert.Equal(t, []string{"robin", "sky.blue"}, names)
	})

	t.Run("the name cannot be written", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		robin := b.child(pat, "robin")
		b.accounts.fails["RenameUsername"] = errGuard
		_, err := b.SetUsername(b.as(pat), robin, "robin.park", guardRight)
		guardFault(t, err)
		require.ErrorIs(t, err, errGuard)
		assert.Empty(t, b.took())
	})
}

func TestRevokeSessions(t *testing.T) {
	t.Parallel()
	b := newChildrenBench(t)
	pat := b.adult("pat")
	robin, alex := b.child(pat, "robin"), b.child(pat, "alex")
	b.passkey(robin)
	for _, id := range []string{robin, robin, alex, pat} {
		b.session(id)
	}

	require.NoError(t, b.RevokeSessions(b.as(pat), robin, guardRight))
	assert.Zero(t, b.live(robin))
	assert.Equal(t, 1, b.live(alex), "the other child stays signed in")
	assert.Equal(t, 1, b.live(pat), "and so does the guardian")
	assert.Equal(t, []guardLine{childrenDid(revokeSessions, pat, robin, map[string]any{"sessions": 2.0})}, b.took())

	require.NoError(t, b.RevokeSessions(b.as(pat), robin, guardRight), "none open is no refusal")
	assert.Equal(t, []guardLine{childrenDid(revokeSessions, pat, robin, map[string]any{"sessions": 0.0})}, b.took())

	assert.Equal(t, []guardEnd{
		{UserID: robin, Why: "signed_out_everywhere", By: pat, Sessions: 2},
		{UserID: robin, Why: "signed_out_everywhere", By: pat},
	}, b.ends.told)
	assert.True(t, b.lets(robin, childrenPassword), "the password stays")
	assert.Equal(t, 1, b.passkeys(robin), "and so does the passkey")
	assert.Equal(t, identity.StatusActive, b.status(robin))
	assert.Equal(t, []string{robin, robin}, b.said("child_signed_out"))

	b.session(robin)
	b.ends.fails = errGuard
	guardFault(t, b.RevokeSessions(b.as(pat), robin, guardRight))
	assert.Equal(t, 1, b.live(robin))
	assert.Empty(t, b.took())
}

func TestDeactivate(t *testing.T) {
	t.Parallel()

	t.Run("one that is on, and again", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat, family := b.adult("pat"), b.company("family")
		robin := b.child(pat, "robin")
		b.belongs(family, robin)
		b.session(robin)

		require.NoError(t, b.Deactivate(b.as(pat), robin, "too late at night", guardRight))
		assert.Equal(t, identity.StatusDeactivated, b.status(robin))
		assert.False(t, b.lets(robin, childrenPassword))
		assert.Zero(t, b.live(robin))
		assert.NotNil(t, b.place(family, robin), "the place in the family stays")
		assert.Equal(t, []guardLine{childrenDid(deactivate, pat, robin, map[string]any{"reason": "too late at night"})}, b.took())
		assert.Equal(t, []string{"user.deactivated " + robin}, b.audits.news.took(), "whoever trusts a token that is out hears of it")

		b.session(robin)
		require.NoError(t, b.Deactivate(b.as(pat), robin, "", guardRight))
		assert.Equal(t, identity.StatusDeactivated, b.status(robin))
		assert.Zero(t, b.live(robin), "whatever was open all the same is not any more")
		assert.Equal(t, []guardLine{childrenDid(deactivate, pat, robin, map[string]any{"reason": "", "unchanged": true})}, b.took())
		assert.Equal(t, []guardEnd{
			{UserID: robin, Why: "account_suspended", By: pat, Sessions: 1},
			{UserID: robin, Why: "account_suspended", By: pat, Sessions: 1},
		}, b.ends.told)
		assert.Empty(t, b.audits.news.took(), "nobody is told a second time")
	})

	t.Run("a reason that is no line", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		robin := b.child(pat, "robin")
		err := b.Deactivate(b.as(pat), robin, "too\x00late", guardRight)
		guardRefused(t, err, connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
		assert.Equal(t, identity.StatusActive, b.status(robin))
		assert.Empty(t, b.took())
	})

	for name, status := range map[string]string{
		"one that waits for a consent":     identity.StatusPendingParentalConsent,
		"one that waits to be deleted":     identity.StatusPendingDeletion,
		"one that nobody has signed in to": identity.StatusInvited,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newChildrenBench(t)
			pat := b.adult("pat")
			robin := b.child(pat, "robin")
			b.turn(robin, status)
			b.session(robin)
			guardRefused(t, b.Deactivate(b.as(pat), robin, "", guardRight), connect.CodeFailedPrecondition, refusal.ChildStatusUnsuited)
			assert.Equal(t, status, b.status(robin), "it stays what it is")
			assert.Equal(t, 1, b.live(robin))
			assert.Equal(t, []guardLine{guardNo(deactivate, pat, robin, "child_status")}, b.took())
		})
	}

	t.Run("a sign-in at the same moment", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t, guardConns)
		pat := b.adult("pat")
		for name, offFirst := range map[string]bool{"robin": true, "alex": false} {
			child := b.child(pat, name)
			switchOff := func(ctx context.Context) error { return b.Deactivate(b.by(ctx, pat), child, "", guardRight) }
			signIn := func(ctx context.Context) error { return b.signIn(ctx, child) }
			if offFirst {
				offErr, inErr := b.inOrder(switchOff, signIn)
				require.NoError(t, offErr)
				require.ErrorIs(t, inErr, errChildrenShut)
			} else {
				inErr, offErr := b.inOrder(signIn, switchOff)
				require.NoError(t, inErr)
				require.NoError(t, offErr)
			}
			assert.Zero(t, b.live(child), name)
		}
	})

	t.Run("faults", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		robin := b.child(pat, "robin")
		for name, broken := range map[string]*error{"the sessions": &b.ends.fails, "the listeners": &b.audits.news.fails} {
			*broken = errGuard
			err := b.Deactivate(b.as(pat), robin, "", guardRight)
			guardFault(t, err)
			require.ErrorIs(t, err, errGuard, name)
			*broken = nil
			assert.Equal(t, identity.StatusActive, b.status(robin), name)
			assert.Empty(t, b.took(), name)
		}
	})
}

func TestReactivate(t *testing.T) {
	t.Parallel()

	t.Run("one that is off, and again", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		robin := b.child(pat, "robin")
		b.session(robin)
		require.NoError(t, b.Deactivate(b.as(pat), robin, "", guardRight))
		require.False(t, b.lets(robin, childrenPassword))
		b.took()
		b.audits.news.took()

		require.NoError(t, b.Reactivate(b.as(pat), robin, guardRight))
		assert.Equal(t, identity.StatusActive, b.status(robin))
		assert.True(t, b.lets(robin, childrenPassword), "with the same password")
		assert.Zero(t, b.live(robin), "what ended stays ended")
		assert.Equal(t, []guardLine{childrenDid(reactivate, pat, robin, nil)}, b.took())
		assert.Equal(t, []string{"user.updated " + robin}, b.audits.news.took())

		b.session(robin)
		require.NoError(t, b.Reactivate(b.as(pat), robin, guardRight))
		assert.Equal(t, 1, b.live(robin))
		assert.Equal(t, []guardLine{childrenDid(reactivate, pat, robin, map[string]any{"unchanged": true})}, b.took())
		assert.Empty(t, b.audits.news.took())
	})

	for name, tc := range map[string]struct {
		status string
		reason refusal.Reason
	}{
		"one that waits for a consent": {identity.StatusPendingParentalConsent, refusal.ParentalConsentRequired},
		"one that waits to be deleted": {identity.StatusPendingDeletion, refusal.ChildStatusUnsuited},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newChildrenBench(t)
			pat := b.adult("pat")
			robin := b.child(pat, "robin")
			b.turn(robin, tc.status)
			guardRefused(t, b.Reactivate(b.as(pat), robin, guardRight), connect.CodeFailedPrecondition, tc.reason)
			assert.Equal(t, tc.status, b.status(robin))
			assert.Equal(t, []guardLine{guardNo(reactivate, pat, robin, "child_status")}, b.took())
			assert.Empty(t, b.said("child_switched_on"))
		})
	}
}

// childrenStatuses are the statuses an account may have, and some that nobody writes, with what switching it off and on
// comes to. A reason is that of the refusal.
var childrenStatuses = map[string]struct {
	off, on             bool
	offReason, onReason refusal.Reason
}{
	"":                                    {off: true},
	identity.StatusActive:                 {off: true},
	"ACTIVE":                              {off: true},
	identity.StatusDeactivated:            {on: true},
	"Deactivated":                         {on: true},
	identity.StatusPendingParentalConsent: {offReason: refusal.ChildStatusUnsuited, onReason: refusal.ParentalConsentRequired},
	"PENDING_PARENTAL_CONSENT":            {offReason: refusal.ChildStatusUnsuited, onReason: refusal.ParentalConsentRequired},
	identity.StatusPendingDeletion:        {offReason: refusal.ChildStatusUnsuited, onReason: refusal.ChildStatusUnsuited},
	identity.StatusInvited:                {offReason: refusal.ChildStatusUnsuited, onReason: refusal.ChildStatusUnsuited},
	"suspended":                           {offReason: refusal.ChildStatusUnsuited, onReason: refusal.ChildStatusUnsuited},
	"active ":                             {offReason: refusal.ChildStatusUnsuited, onReason: refusal.ChildStatusUnsuited},
	" deactivated":                        {offReason: refusal.ChildStatusUnsuited, onReason: refusal.ChildStatusUnsuited},
}

// childrenSwitch checks what off or on says of a status.
func childrenSwitch(t *testing.T, change bool, err error, want bool, reason refusal.Reason) {
	t.Helper()
	assert.Equal(t, want, change)
	if reason == "" {
		assert.NoError(t, err)
		return
	}
	guardRefused(t, err, connect.CodeFailedPrecondition, reason)
}

func TestOff(t *testing.T) {
	t.Parallel()
	for status, tc := range childrenStatuses {
		t.Run("a status of "+strings.ReplaceAll(status, " ", "_"), func(t *testing.T) {
			t.Parallel()
			change, err := off(status)
			childrenSwitch(t, change, err, tc.off, tc.offReason)
		})
	}
}

func TestOn(t *testing.T) {
	t.Parallel()
	for status, tc := range childrenStatuses {
		t.Run("a status of "+strings.ReplaceAll(status, " ", "_"), func(t *testing.T) {
			t.Parallel()
			change, err := on(status)
			childrenSwitch(t, change, err, tc.on, tc.onReason)
		})
	}
}

func TestDeleteChild(t *testing.T) {
	t.Parallel()

	t.Run("with everything that is its own", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat, sam, family := b.adult("pat"), b.adult("sam"), b.company("family")
		empty := b.rows()
		made, err := b.send(pat, "", childrenRobin(func(c *NewChild) { c.TenantID = family }))
		require.NoError(t, err)
		robin := made.Child.ID
		b.consent(sam, robin)
		b.session(robin)
		b.passkey(robin)
		kept := b.kept(robin)
		require.Len(t, kept, 2)
		b.took()

		require.NoError(t, b.DeleteChild(b.as(pat), " "+robin, guardRight))
		assert.Nil(t, b.user(robin))
		assert.Zero(t, b.live(robin))
		assert.Zero(t, b.passkeys(robin))
		empty.Consents = 2
		assert.Equal(t, empty, b.rows(), "the name, the place and both ties are gone, and the consents are kept")
		assert.Equal(t, kept, b.kept(robin), "as they were given")
		assert.Equal(t, []guardEnd{{UserID: robin, Why: "account_closed", By: pat, Sessions: 1}}, b.ends.told)
		assert.Equal(t, []guardLine{childrenDid(deleteChild, pat, robin, nil)}, b.took())
		assert.Equal(t, []string{robin}, b.said("child_deleted"))
		b.seen = map[string]bool{}
		assert.Subset(t, b.took(), childrenLines(pat, robin, made.Consent, nil), "the lines about the child stay on the audit list")

		another, err := b.send(pat, "", childrenRobin())
		require.NoError(t, err, "the name is free")
		assert.NotEqual(t, robin, another.Child.ID)
	})

	for name, status := range map[string]string{
		"one that is off": identity.StatusDeactivated, "one that waits to be deleted": identity.StatusPendingDeletion,
		"one that the project's directory switched off": identity.StatusSuspended,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newChildrenBench(t)
			pat := b.adult("pat")
			robin := b.child(pat, "robin")
			b.turn(robin, status)
			require.NoError(t, b.DeleteChild(b.as(pat), robin, guardRight))
			assert.Nil(t, b.user(robin))
		})
	}

	t.Run("one that waits for a consent", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		robin := b.child(pat, "robin")
		b.turn(robin, identity.StatusPendingParentalConsent)
		guardRefused(t, b.DeleteChild(b.as(pat), robin, guardRight), connect.CodePermissionDenied, refusal.NotGuardian)
		assert.NotNil(t, b.user(robin))
		assert.Equal(t, []guardLine{guardNo(deleteChild, pat, robin, "not_guardian")}, b.took())
	})

	t.Run("closing fails", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		robin := b.child(pat, "robin")
		b.session(robin)
		before := b.rows()
		b.accounts.fails["Close"] = errGuard
		err := b.DeleteChild(b.as(pat), robin, guardRight)
		guardFault(t, err)
		require.ErrorIs(t, err, errGuard)
		assert.Equal(t, before, b.rows())
		assert.Equal(t, 1, b.live(robin))
		assert.Empty(t, b.ends.told)
		assert.Empty(t, b.took())
		assert.Empty(t, b.said("child_deleted"))
		receipt, err := b.Guardians.Deleted(b.ctx, pat, robin)
		require.NoError(t, err)
		assert.False(t, receipt, "there is no receipt for what was not done")

		delete(b.accounts.fails, "Close")
		require.NoError(t, b.DeleteChild(b.as(pat), robin, guardRight))
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t, guardConns)
		pat := b.adult("pat")
		robin := b.child(pat, "robin")
		remove := func(ctx context.Context) error { return b.DeleteChild(b.by(ctx, pat), robin, guardRight) }
		first, second := b.inOrder(remove, remove)
		require.NoError(t, first)
		guardRefused(t, second, connect.CodePermissionDenied, refusal.NotGuardian)
		assert.NoError(t, b.DeleteChild(b.as(pat), robin, guardRight), "sent again, it is answered")
	})
}

func TestDeletedBefore(t *testing.T) {
	t.Parallel()

	t.Run("sent again", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat, sam := b.adult("pat"), b.adult("sam")
		robin := b.child(pat, "robin")
		b.tie(sam, robin)
		answer := b.answers.ask(pat, deleteChild, robin)
		require.NoError(t, b.DeleteChild(b.as(pat), robin, answer))
		b.took()

		for name, given := range map[string]StepUp{"a password": guardRight, "a passkey": b.answers.ask(pat, deleteChild, robin)} {
			require.NoError(t, b.DeleteChild(b.as(pat), robin, given), name)
			assert.Equal(t, []guardLine{
				childrenDid(deleteChild, pat, robin, map[string]any{"completion_replayed": true}),
			}, b.took())
		}
		for name, given := range map[string]StepUp{
			"the answer that was used": answer, "a wrong password": {Password: "a guess"}, "nothing": {},
		} {
			guardRefused(t, b.DeleteChild(b.as(pat), robin, given), connect.CodeUnauthenticated, refusal.GuardianStepUpFailed)
			assert.Equal(t, []guardLine{guardNo(deleteChild, pat, robin, "step_up")}, b.took(), name)
		}

		guardRefused(t, b.DeleteChild(b.as(sam), robin, guardRight), connect.CodePermissionDenied, refusal.NotGuardian)
		assert.Equal(t, []guardLine{guardNo(deleteChild, sam, robin, "not_guardian")}, b.took(), "it was pat who deleted the child")
		assert.Equal(t, []string{robin}, b.said("child_deleted"), "it was done once")

		b.turn(pat, identity.StatusDeactivated)
		guardRefused(t, b.DeleteChild(b.as(pat), robin, guardRight), connect.CodeFailedPrecondition, refusal.AccountNotActive)
	})

	t.Run("an account that has a receipt", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		robin := b.child(pat, "robin")
		require.NoError(t, b.Guardians.AddDeletion(b.ctx, pat, robin, guardNow))
		guardFault(t, b.DeleteChild(b.as(pat), robin, guardRight))
		assert.NotNil(t, b.user(robin))
		assert.Empty(t, b.took())
	})

	t.Run("the rules cannot be read", func(t *testing.T) {
		t.Parallel()
		b := newChildrenBench(t)
		pat := b.adult("pat")
		require.NoError(t, b.Guardians.AddDeletion(b.ctx, pat, "robin", guardNow))
		b.settings.fails = errGuard
		err := b.DeleteChild(b.as(pat), "robin", guardRight)
		guardFault(t, err)
		require.ErrorIs(t, err, errGuard)
	})
}

func TestMayDelete(t *testing.T) {
	t.Parallel()
	person := func(status string, change ...func(*identity.User)) *identity.User {
		u := &identity.User{ID: "somebody", Status: status, Kind: identity.UserKindHuman}
		for _, c := range change {
			c(u)
		}
		return u
	}
	active := person(identity.StatusActive)
	for status, want := range map[string]bool{
		"": true, identity.StatusActive: true, "ACTIVE": true, identity.StatusDeactivated: true, "Deactivated": true,
		identity.StatusPendingDeletion: true, "PENDING_DELETION": true, identity.StatusPendingParentalConsent: false,
		identity.StatusInvited: false, identity.StatusSuspended: true, "Suspended": true,
	} {
		assert.Equal(t, want, mayDelete(active, person(status)), "a child whose status is %q", status)
	}
	assert.False(t, mayDelete(active, person("active ")), "a status is taken as it is written")
	for status, want := range map[string]bool{
		"": true, identity.StatusActive: true, identity.StatusDeactivated: false, identity.StatusPendingDeletion: false,
		identity.StatusPendingParentalConsent: false, identity.StatusInvited: false,
	} {
		assert.Equal(t, want, mayDelete(person(status), active), "a guardian whose status is %q", status)
	}
	for name, change := range map[string]func(*identity.User){
		"one without a name": func(u *identity.User) { u.IsAnonymous = true },
		"no person":          func(u *identity.User) { u.Kind = identity.UserKindNonHuman },
		"one merged away":    func(u *identity.User) { u.MergedIntoUserID = "another" },
	} {
		assert.False(t, mayDelete(active, person(identity.StatusActive, change)), "%s as the child", name)
		assert.False(t, mayDelete(person(identity.StatusActive, change), active), "%s as the guardian", name)
	}
	assert.False(t, mayDelete(nil, active))
	assert.False(t, mayDelete(active, nil))
}
