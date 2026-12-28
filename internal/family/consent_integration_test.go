package family

import (
	"context"
	"errors"
	"maps"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// consentCredentials also sets passwords, of which it keeps nothing.
type consentCredentials struct{ *guardCredentials }

func (consentCredentials) Fit(context.Context, string, identity.Name) error { return nil }

func (consentCredentials) Hash(context.Context, string) (string, error) { return "a hash", nil }

func (consentCredentials) SetPassword(context.Context, string, string) error { return nil }

// consentNames takes every name as it is typed.
type consentNames struct{ Names }

func (consentNames) Typed(_ context.Context, kind, typed string) (identity.Name, error) {
	return identity.Name{Kind: kind, Value: typed}, nil
}

// consentAccounts keeps no name it is given, and deletes an account it closes.
type consentAccounts struct {
	identity.Accounts
	users *store.Users
}

func (consentAccounts) Add(context.Context, string, identity.Name, string) (identity.Identifier, error) {
	return identity.Identifier{}, nil
}

func (a consentAccounts) Close(ctx context.Context, userID, _ string) error {
	return consentDeleted(ctx, a.users, userID)
}

func consentDeleted(ctx context.Context, users *store.Users, userID string) error {
	deleted, err := users.Delete(ctx, userID, "")
	if err == nil && !deleted {
		return errors.New("the account to delete is gone")
	}
	return err
}

// newConsentBench is a guardBench on which every action of a guardian can be done.
func newConsentBench(t *testing.T, change ...func(*pgxpool.Config)) *guardBench {
	t.Helper()
	b := newGuardBench(t, change...)
	b.Credentials, b.Names, b.Accounts = consentCredentials{b.keys}, consentNames{}, consentAccounts{users: b.users}
	return b
}

// consentAction is one thing a guardian does for a child who is there.
type consentAction struct {
	act action
	// from is the status of a child it is done for.
	from string
	do   func(ctx context.Context, b *guardBench, childID string, given StepUp) error
}

// consentActions are all of them but the consent itself, by what they do.
var consentActions = map[string]consentAction{
	"look at the profile": {viewChild, identity.StatusActive, func(ctx context.Context, b *guardBench, childID string, given StepUp) error {
		_, err := b.Child(ctx, childID, given)
		return err
	}},
	"set the password": {setPassword, identity.StatusActive, func(ctx context.Context, b *guardBench, childID string, given StepUp) error {
		return b.SetPassword(ctx, childID, "a longer password", given)
	}},
	"set the username": {setUsername, identity.StatusActive, func(ctx context.Context, b *guardBench, childID string, given StepUp) error {
		_, err := b.SetUsername(ctx, childID, "robin", given)
		return err
	}},
	"sign out": {revokeSessions, identity.StatusActive, func(ctx context.Context, b *guardBench, childID string, given StepUp) error {
		return b.RevokeSessions(ctx, childID, given)
	}},
	"switch off": {deactivate, identity.StatusActive, func(ctx context.Context, b *guardBench, childID string, given StepUp) error {
		return b.Deactivate(ctx, childID, "", given)
	}},
	"switch on": {reactivate, identity.StatusDeactivated, func(ctx context.Context, b *guardBench, childID string, given StepUp) error {
		return b.Reactivate(ctx, childID, given)
	}},
	"delete": {deleteChild, identity.StatusActive, func(ctx context.Context, b *guardBench, childID string, given StepUp) error {
		return b.DeleteChild(ctx, childID, given)
	}},
}

// consentChild adds a child with a status. One who does not wait for a consent has that of a guardian, and is signed in.
func (b *guardBench) consentChild(name, status, guardianID string) string {
	b.t.Helper()
	childID := b.account(name, 9, status)
	if status != identity.StatusPendingParentalConsent {
		b.consent(guardianID, childID)
		b.session(childID)
	}
	return childID
}

// signIn opens a session as every way to sign in does: with the account held, and asking whether it may enter.
func (b *guardBench) signIn(ctx context.Context, userID string) error {
	return b.DB.InTx(ctx, func(ctx context.Context) error {
		may, err := b.sessions.HoldAccount(ctx, userID)
		if err != nil {
			return err
		}
		u, err := b.users.Get(ctx, userID)
		if err != nil {
			return err
		}
		if u == nil {
			return errAccountInactive
		}
		if err := b.Enter(ctx, u, identity.NewSession{UserID: userID}); err != nil {
			return err
		}
		if !may {
			return errAccountInactive
		}
		if err := b.opened(ctx, userID); err != nil {
			return err
		}
		return guardPause(ctx)
	})
}

// everyRow is what is kept in the tables that a change of a child's guardians or of its passkeys writes to.
func (b *guardBench) everyRow() []string {
	b.t.Helper()
	rows, err := b.DB.Query(b.ctx, `
		SELECT 'user ' || to_jsonb(r)::text AS row FROM users AS r WHERE r.project_id = $1
		UNION ALL SELECT 'guardian ' || to_jsonb(r)::text FROM guardian_edges AS r WHERE r.project_id = $1
		UNION ALL SELECT 'consent ' || to_jsonb(r)::text FROM parental_consents AS r WHERE r.project_id = $1
		UNION ALL SELECT 'invitation ' || to_jsonb(r)::text FROM guardian_invitations AS r WHERE r.project_id = $1
		UNION ALL SELECT 'passkey ' || to_jsonb(r)::text FROM passkeys AS r WHERE r.project_id = $1
		UNION ALL SELECT 'passkey asked for ' || to_jsonb(r)::text FROM passkey_challenges AS r WHERE r.project_id = $1
		UNION ALL SELECT 'session ' || to_jsonb(r)::text FROM sessions AS r WHERE r.project_id = $1
		UNION ALL SELECT 'audit line ' || to_jsonb(r)::text FROM audit_events AS r WHERE r.project_id = $1
		ORDER BY row`, b.project)
	require.NoError(b.t, err)
	kept, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(b.t, err)
	return kept
}

func TestAChildWaitsForAParent(t *testing.T) {
	t.Parallel()
	b := newConsentBench(t)
	b.settings.rules.Markets = map[string]Thresholds{"GB": {ChildMaxAge: 12, AdultAge: 18}, "US": {ChildMaxAge: 12, AdultAge: 18}}
	b.settings.rules.DefaultMarket = "US"
	pat, sam := b.adult("pat"), b.adult("sam")

	child, err := b.Age(b.ctx, guardBorn(9), "GB")
	require.NoError(t, err)
	require.True(t, child, "so the account that is made waits")
	robin := b.account("robin", 9, identity.StatusPendingParentalConsent, func(u *identity.User) { u.Market = "GB" })
	assert.Equal(t, errConsentRequired, b.signIn(b.ctx, robin))
	assert.Zero(t, b.live(robin))

	first, err := b.Grant(b.as(pat), robin, "2026-01", guardRight)
	require.NoError(t, err)
	assert.Equal(t, store.ParentalConsent{
		ID: first.Consent.ID, ProjectID: b.project, ChildUserID: robin, ConsentingUserID: pat, PolicyVersion: "2026-01",
		Factors: FactorVerifiedPhone, SteppedUp: true, ConsentIP: "192.0.2.7", ConsentUserAgent: "an app", GrantedAtMs: guardNow, Market: "GB",
	}, first.Consent)
	require.NoError(t, b.signIn(b.ctx, robin))
	require.NoError(t, b.signIn(b.ctx, robin))

	_, err = b.Grant(b.as(sam), robin, "2026-01", guardRight)
	assert.Equal(t, errConsentNotAwaited, err)
	guardians := func() []string {
		t.Helper()
		ids, err := b.Guardians.Of(b.ctx, robin, "", 10)
		require.NoError(t, err)
		return ids
	}
	assert.Equal(t, []string{pat}, guardians())
	assert.Equal(t, []store.ParentalConsent{first.Consent}, b.kept(robin))
	assert.ElementsMatch(t, append(consentLines(first.Consent, FactorVerifiedPhone), guardNo(grantConsent, sam, robin, "child_status")), b.took())

	left, err := b.Revoke(b.as(pat), robin, "we moved")
	require.NoError(t, err)
	assert.Equal(t, Consented{Consent: consentEnded(first.Consent), ChildStatus: identity.StatusPendingParentalConsent}, left)
	assert.Equal(t, []guardEnd{{UserID: robin, Why: "account_suspended", By: pat, Sessions: 2}}, b.ends.told)
	assert.Zero(t, b.live(robin))
	assert.Equal(t, errConsentRequired, b.signIn(b.ctx, robin))
	assert.Empty(t, guardians())
	assert.ElementsMatch(t, consentOver(first.Consent, "we moved", "pending_parental_consent", 2, false), b.took())

	b.clock.Add(guardDay)
	second, err := b.Grant(b.as(pat), robin, "2026-02", guardRight)
	require.NoError(t, err)
	assert.Equal(t, []string{pat}, guardians())
	assert.Equal(t, []store.ParentalConsent{left.Consent, second.Consent}, b.kept(robin))
	assert.ElementsMatch(t, consentLines(second.Consent, FactorVerifiedPhone), b.took())
	require.NoError(t, b.signIn(b.ctx, robin))
	b.sound()
}

// consentCall is one of two calls about a child that come at the same moment.
type consentCall func(ctx context.Context, b *guardBench, childID string) error

// consentPair is two calls that meet, what each comes to when the one is first, and what when the other is.
type consentPair struct {
	from                 string
	one, other           consentCall
	oneFirst, otherFirst [2]error
}

func TestNoChildIsOpenWithoutConsent(t *testing.T) {
	t.Parallel()
	const rounds = 100
	grants := func(name string) consentCall {
		return func(ctx context.Context, b *guardBench, childID string) error {
			_, err := b.Grant(b.by(ctx, b.id(name)), childID, "2026-01", guardRight)
			return err
		}
	}
	takesBack := func(ctx context.Context, b *guardBench, childID string) error {
		_, err := b.Revoke(b.by(ctx, b.id("pat")), childID, "")
		return err
	}
	pairs := map[string]consentPair{
		"a consent and another": {
			from: identity.StatusPendingParentalConsent, one: grants("pat"), other: grants("sam"),
			oneFirst: [2]error{nil, errConsentNotAwaited}, otherFirst: [2]error{errConsentNotAwaited, nil},
		},
		"a consent and its end": {
			from: identity.StatusPendingParentalConsent, one: grants("pat"), other: takesBack,
			oneFirst: [2]error{nil, nil}, otherFirst: [2]error{nil, errNoActiveConsent},
		},
		"a consent and the end of another's": {
			from: identity.StatusActive, one: grants("sam"), other: takesBack,
			oneFirst: [2]error{errConsentNotAwaited, nil}, otherFirst: [2]error{nil, nil},
		},
		"the end and a sign-in": {
			from: identity.StatusActive, one: takesBack,
			other: func(ctx context.Context, b *guardBench, childID string) error { return b.signIn(ctx, childID) },
			// Whoever comes in first is signed out again.
			oneFirst: [2]error{nil, errConsentRequired}, otherFirst: [2]error{nil, nil},
		},
		"a consent and the deletion of the account": {
			from: identity.StatusPendingParentalConsent, one: grants("pat"),
			other: func(ctx context.Context, b *guardBench, childID string) error {
				return b.DB.InTx(ctx, func(ctx context.Context) error {
					if err := consentDeleted(ctx, b.users, childID); err != nil {
						return err
					}
					return guardPause(ctx)
				})
			},
			oneFirst: [2]error{nil, nil}, otherFirst: [2]error{errConsentNotAwaited, nil},
		},
	}
	for name, a := range consentActions {
		pair := consentPair{
			from: a.from, one: takesBack,
			other: func(ctx context.Context, b *guardBench, childID string) error {
				return a.do(b.by(ctx, b.id("pat")), b, childID, guardRight)
			},
			oneFirst: [2]error{nil, errNotGuardian}, otherFirst: [2]error{nil, nil},
		}
		if a.act == deleteChild {
			pair.otherFirst = [2]error{errNoActiveConsent, nil}
		}
		pairs["the end, and a guardian who wants to "+name] = pair
	}
	for name, pair := range pairs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newConsentBench(t, guardConns)
			pat := b.adult("pat")
			b.adult("sam")
			for round := range rounds {
				for _, oneFirst := range []bool{true, false} {
					childID := b.consentChild("child-"+strconv.Itoa(round)+"-"+strconv.FormatBool(oneFirst), pair.from, pat)
					one := func(ctx context.Context) error { return pair.one(ctx, b, childID) }
					other := func(ctx context.Context) error { return pair.other(ctx, b, childID) }
					var got [2]error
					want := pair.oneFirst
					if oneFirst {
						got[0], got[1] = b.inOrder(one, other)
					} else {
						want = pair.otherFirst
						got[1], got[0] = b.inOrder(other, one)
					}
					require.Equal(t, want, got, "round %d, the one is first: %t", round, oneFirst)
					b.sound()
				}
			}
		})
	}

	for name, tc := range map[string]struct {
		from string
		call consentCall
	}{
		"a consent": {identity.StatusPendingParentalConsent, grants("pat")},
		"its end":   {identity.StatusActive, takesBack},
	} {
		t.Run(name+" of which a statement fails", func(t *testing.T) {
			t.Parallel()
			breaks := &storetest.Cut{}
			b := newConsentBench(t, breaks.Into, guardConns)
			pat := b.adult("pat")
			failed := 0
			for nth, through := 1, false; !through; nth++ {
				require.Less(t, nth, 200, "it never came to its end")
				childID := b.consentChild("child-"+strconv.Itoa(nth), tc.from, pat)
				before := b.everyRow()
				left := nth
				breaks.When(func(string) storetest.Fate {
					left--
					if left == 0 {
						return storetest.Lost
					}
					return storetest.Answered
				})
				err := tc.call(b.ctx, b, childID)
				breaks.When(nil)
				through = left > 0
				if through {
					require.NoError(t, err)
				} else if err != nil {
					failed++
					guardFault(t, err)
					require.Equal(t, before, b.everyRow(), "after statement %d", nth)
				}
				b.sound()
			}
			assert.Greater(t, failed, 6, "each row it writes is a statement of its own")
		})
	}
}

func TestAGuardianShowsThatTheyAreThere(t *testing.T) {
	t.Parallel()
	actions := map[string]consentAction{
		"make an account": {createChild, "", func(ctx context.Context, b *guardBench, _ string, given StepUp) error {
			_, _, err := b.guardianFor(ctx, b.settings.rules, createChild, "", given)
			return err
		}},
		"consent": {grantConsent, identity.StatusPendingParentalConsent, func(ctx context.Context, b *guardBench, childID string, given StepUp) error {
			_, err := b.Grant(ctx, childID, "2026-01", given)
			return err
		}},
	}
	maps.Copy(actions, consentActions)
	// childFor adds a child for an action of pat's. Whoever makes an account names none.
	childFor := func(b *guardBench, a consentAction, name string) string {
		if a.act == createChild {
			return ""
		}
		return b.consentChild(name, a.from, b.id("pat"))
	}
	// refused checks that the step-up was not taken and that nothing was done.
	refused := func(t *testing.T, b *guardBench, a consentAction, childID string, err error) {
		t.Helper()
		assert.Equal(t, errStepUpFailed, err)
		assert.Equal(t, []guardLine{guardNo(a.act, b.id("pat"), childID, "step_up")}, b.took())
		if childID != "" {
			assert.Equal(t, a.from, b.status(childID))
		}
	}

	for name, a := range actions {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newConsentBench(t)
			pat := b.adult("pat")
			elsewhere := viewChild
			if a.act == viewChild {
				elsewhere = deleteChild
			}
			both := func(childID string) StepUp {
				given := b.answers.ask(pat, a.act, childID)
				given.Password = guardPassword
				return given
			}
			for i, way := range []struct {
				name  string
				given func(childID string) StepUp
				taken bool
			}{
				{"the right password", func(string) StepUp { return guardRight }, true},
				{"a wrong password", func(string) StepUp { return StepUp{Password: "a guess"} }, false},
				{"nothing", func(string) StepUp { return StepUp{} }, false},
				{"a password and a passkey", both, false},
				{"a passkey", func(childID string) StepUp { return b.answers.ask(pat, a.act, childID) }, true},
				{"a passkey, for another action", func(childID string) StepUp { return b.answers.ask(pat, elsewhere, childID) }, false},
				{"a passkey, for another child", func(string) StepUp { return b.answers.ask(pat, a.act, b.id("alex")) }, false},
				{"a passkey, used before", func(childID string) StepUp {
					given := b.answers.ask(pat, a.act, childID)
					require.NoError(t, b.Approvals.Approve(b.as(pat), given.Passkey.ChallengeID, given.Passkey.CredentialJSON, a.act.stepUp, childID))
					return given
				}, false},
			} {
				childID := childFor(b, a, "child-"+strconv.Itoa(i))
				err := a.do(b.as(pat), b, childID, way.given(childID))
				if !way.taken {
					refused(t, b, a, childID, err)
					continue
				}
				require.NoError(t, err, way.name)
				for _, line := range b.took() {
					assert.True(t, line.Success, way.name)
				}
			}
			assert.Equal(t, 1, b.keys.wrong[pat], "one of them was a guess")
		})

		t.Run(name+", after many guesses", func(t *testing.T) {
			t.Parallel()
			b := newConsentBench(t)
			pat := b.adult("pat")
			guess := StepUp{Password: "a guess"}
			tries := 0
			try := func(given StepUp) (childID string, err error) {
				tries++
				childID = childFor(b, a, "child-"+strconv.Itoa(tries))
				return childID, a.do(b.as(pat), b, childID, given)
			}
			// guesses makes some at a sign-in and some at this action.
			guesses := func(atSignIn, here int) {
				t.Helper()
				for range atSignIn {
					_, err := b.keys.CheckPassword(b.ctx, pat, guess.Password)
					require.Error(t, err)
				}
				for range here {
					childID, err := try(guess)
					refused(t, b, a, childID, err)
				}
			}
			guesses(5, guardGuesses-1-5)
			_, err := try(guardRight)
			require.NoError(t, err, "one guess is left, and the right password begins the count again")
			b.took()

			guesses(5, guardGuesses-5)
			childID, err := try(guardRight)
			refused(t, b, a, childID, err)
			_, err = b.keys.CheckPassword(b.ctx, pat, guardPassword)
			require.Error(t, err, "nor does it open the account")
		})

		t.Run(name+", without a password", func(t *testing.T) {
			t.Parallel()
			b := newConsentBench(t)
			pat := b.account("pat", 40, identity.StatusActive)
			b.name(pat, identity.KindPhone, b.number())
			for i, given := range []StepUp{{}, guardRight} {
				childID := childFor(b, a, "child-"+strconv.Itoa(i))
				refused(t, b, a, childID, a.do(b.as(pat), b, childID, given))
			}

			b.settings.rules.GuardianUnproved = true
			childID := childFor(b, a, "child-of-a-host")
			require.NoError(t, a.do(b.as(pat), b, childID, StepUp{}))
			if a.act != grantConsent {
				return
			}
			kept := b.kept(childID)
			require.Len(t, kept, 1)
			assert.False(t, kept[0].SteppedUp)
			lines := b.took()
			assert.ElementsMatch(t, consentLines(kept[0], FactorVerifiedPhone), lines)

			sam := b.adult("sam")
			_, err := b.Grant(b.as(sam), b.waiting("alex"), "2026-01", StepUp{})
			assert.Equal(t, errStepUpFailed, err, "who has a password shows it there too")
		})
	}
}
