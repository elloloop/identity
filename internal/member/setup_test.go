package member

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// madeAlice makes alice@acme.example, who has not set it up, and returns the account's id and the token of the link.
func (b *madeBench) madeAlice(ctx context.Context, t *testing.T, tenantID string) (userID, token string) {
	t.Helper()
	made, err := b.s.makeAccount(ctx, madeFor(tenantID))
	require.NoError(t, err)
	return made.Invitation.UserID, b.lastLink(t, setUpMail)
}

// aliceIn is madeAlice, who has set the account up.
func (b *madeBench) aliceIn(ctx context.Context, t *testing.T, tenantID string) (userID string) {
	t.Helper()
	userID, token := b.madeAlice(ctx, t, tenantID)
	_, err := b.opensLink(ctx, t, token, madeSecret)
	require.NoError(t, err)
	return userID
}

// opensLink sets an account up as somebody does who got a link by mail.
func (b *madeBench) opensLink(ctx context.Context, t *testing.T, token, password string) (Entered, error) {
	t.Helper()
	inv, err := b.s.Named(ctx, token)
	require.NoError(t, err)
	require.NotNil(t, inv)
	return b.s.setUpByLink(madeAs(ctx, ""), *inv, ToSignUp{Token: token, Password: password})
}

// handedCode makes alice@acme.example and returns a code that sets it up.
func (b *madeBench) handedCode(ctx context.Context, t *testing.T, tenantID string) (userID, code string) {
	t.Helper()
	userID, _ = b.madeAlice(ctx, t, tenantID)
	return userID, b.nextCode(ctx, t, tenantID, userID)
}

func (b *madeBench) nextCode(ctx context.Context, t *testing.T, tenantID, userID string) string {
	t.Helper()
	reset, err := b.s.ResetAccount(ctx, ToReset{TenantID: tenantID, UserID: userID, HandOver: true})
	require.NoError(t, err)
	require.NotEmpty(t, reset.Code)
	return reset.Code
}

// typesCode sets an account up as somebody does who was handed a code.
func (b *madeBench) typesCode(ctx context.Context, name, code string) (Entered, error) {
	return b.s.setUpByCode(madeAs(ctx, ""), ToSignUp{Token: code, AccountName: name, Password: madeSecret})
}

// madeWrong is a code of the right shape that no test is ever given.
const madeWrong = "AAAAAAAAAAAA"

func TestSetUpByLink(t *testing.T) {
	t.Parallel()

	t.Run("the first time", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, token := b.madeAlice(ctx, t, acme.ID)

		in, err := b.opensLink(ctx, t, token, madeSecret)

		require.NoError(t, err)
		assert.Equal(t, userID, in.User.ID)
		assert.Equal(t, identity.StatusActive, in.User.Status)
		assert.Equal(t, "hash of "+madeSecret, b.account(ctx, t, userID).PasswordHash)
		assert.Equal(t, acme.ID, in.Session.TenantID)
		opened := b.sessions()
		require.Len(t, opened, 1)
		assert.True(t, opened[0].NewAccount)
		require.Len(t, opened[0].Proved, 1)
		assert.Equal(t, identity.WayPassword, opened[0].Proved[0].Way)
		assert.Empty(t, opened[0].Proved[0].IdentifierID, "the link proves no address")
	})

	t.Run("after a reset", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID := b.aliceIn(ctx, t, acme.ID)
		b.passes(madeHour)
		_, err := b.s.ResetAccount(ctx, ToReset{TenantID: acme.ID, UserID: userID, Delivery: "alice@acme.example"})
		require.NoError(t, err)

		in, err := b.opensLink(ctx, t, b.lastLink(t, setUpMail), "another good password")

		require.NoError(t, err)
		assert.Equal(t, userID, in.User.ID)
		assert.Equal(t, "hash of another good password", b.account(ctx, t, userID).PasswordHash)
		assert.False(t, b.sessions()[1].NewAccount)
	})

	for name, spoil := range map[string]func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID, token string){
		"an old link after a new one": func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _, _ string) {
			t.Helper()
			b.madeAlice(ctx, t, acme.ID)
		},
		"used before": func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, _, token string) {
			t.Helper()
			_, err := b.opensLink(ctx, t, token, madeSecret)
			require.NoError(t, err)
		},
		"the account was suspended": func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID, _ string) {
			t.Helper()
			_, err := b.s.SuspendMember(ctx, acme.ID, userID)
			require.NoError(t, err)
		},
		"whoever sent it was removed": func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _, _ string) {
			t.Helper()
			require.NoError(t, b.s.End(ctx, acme.ID, identity.ProjectOf(ctx).ID+"-adam"))
		},
		"the domain was let go": func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _, _ string) {
			t.Helper()
			gone, err := b.domains.Delete(ctx, acme.ID+"-acme.example")
			require.NoError(t, err)
			require.True(t, gone)
		},
		"such accounts are not admitted any more": func(_ context.Context, _ *testing.T, b *madeBench, _ identity.Tenant, _, _ string) {
			b.notAdmitted = true
		},
		"it ran out": func(_ context.Context, _ *testing.T, b *madeBench, _ identity.Tenant, _, _ string) {
			b.passes(7 * madeDay)
		},
		"somebody else saw it": func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID, _ string) {
			t.Helper()
			b.write(ctx, t, `UPDATE tenant_invitations SET token_only_in_email = false WHERE project_id = $1 AND user_id = $2`, userID)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, _ := newMadeCompany(t)
			adminID := b.person(ctx, t, "Adam", "adam@acme.example")
			b.joins(ctx, t, acme.ID, adminID, identity.RoleAdmin)
			userID, token := b.madeAlice(madeAs(ctx, adminID), t, acme.ID)
			spoil(ctx, t, b, acme, userID, token)
			before, sessions := b.account(ctx, t, userID), len(b.sessions())

			_, err := b.opensLink(ctx, t, token, "another good password")

			madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.SetupNotOpen)
			assert.Equal(t, before.PasswordHash, b.account(ctx, t, userID).PasswordHash)
			assert.Len(t, b.sessions(), sessions)
		})
	}
}

func TestSetUpByCode(t *testing.T) {
	t.Parallel()
	const name = "alice@acme.example"

	t.Run("right", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, code := b.handedCode(ctx, t, acme.ID)

		in, err := b.typesCode(ctx, name, code)

		require.NoError(t, err)
		assert.Equal(t, userID, in.User.ID)
		assert.Len(t, b.sessions(), 1)
		assert.Equal(t, []string{userID}, b.noted("right"))
		assert.Empty(t, b.noted("wrong"))
	})

	t.Run("in small letters and in groups", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		_, code := b.handedCode(ctx, t, acme.ID)
		small := strings.ToLower(code)

		_, err := b.typesCode(ctx, " Alice@Acme.example ", " "+small[:4]+" "+small[4:8]+"-"+small[8:]+" ")

		require.NoError(t, err)
	})

	t.Run("four wrong and then right", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, code := b.handedCode(ctx, t, acme.ID)
		for range codeWrongEnds - 1 {
			_, err := b.typesCode(ctx, name, madeWrong)
			madeRefusedFor(t, err, connect.CodeUnauthenticated, refusal.SetupCodeWrong)
		}

		_, err := b.typesCode(ctx, name, code)

		require.NoError(t, err)
		assert.Equal(t, []string{userID, userID, userID, userID}, b.noted("wrong"))
	})

	t.Run("five wrong end it", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		_, code := b.handedCode(ctx, t, acme.ID)
		var wrong error
		for range codeWrongEnds {
			_, wrong = b.typesCode(ctx, name, madeWrong)
		}

		_, err := b.typesCode(ctx, name, code)

		madeRefusedFor(t, err, connect.CodeUnauthenticated, refusal.SetupCodeWrong)
		assert.Equal(t, wrong, err)
	})

	t.Run("nobody learns which names have a code", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		_, code := b.handedCode(ctx, t, acme.ID)
		p := madeFor(acme.ID)
		p.Username = "bob"
		_, err := b.s.makeAccount(ctx, p)
		require.NoError(t, err)
		_, wrong := b.typesCode(ctx, name, madeWrong)

		for _, other := range []string{"nobody@acme.example", "olive@acme.example", "bob@acme.example", "somebody", "a b", ""} {
			_, err := b.typesCode(ctx, other, code)
			assert.Equal(t, wrong, err, other)
		}
		_, err = b.typesCode(ctx, name, code)
		require.NoError(t, err, "a guess at another name does not count against this one")
	})

	for title, spoil := range map[string]func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string){
		"after its hour": func(_ context.Context, _ *testing.T, b *madeBench, _ identity.Tenant, _ string) { b.passes(madeHour) },
		"after a new code": func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
			t.Helper()
			b.nextCode(ctx, t, acme.ID, userID)
		},
		"after a suspension": func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
			t.Helper()
			_, err := b.s.SuspendMember(ctx, acme.ID, userID)
			require.NoError(t, err)
		},
		"while the account is locked": func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID string) {
			t.Helper()
			_, err := b.users.CountWrong(ctx, userID, 1, madeNow+madeHour, madeNow)
			require.NoError(t, err)
		},
	} {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, _ := newMadeCompany(t)
			userID, code := b.handedCode(ctx, t, acme.ID)
			spoil(ctx, t, b, acme, userID)

			_, err := b.typesCode(ctx, name, code)

			madeRefusedFor(t, err, connect.CodeUnauthenticated, refusal.SetupCodeWrong)
			assert.Empty(t, b.sessions())
		})
	}

	t.Run("ten at once", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		_, code := b.handedCode(ctx, t, acme.ID)

		errs := madeAtOnce(10, func(int) error {
			_, err := b.typesCode(ctx, name, madeWrong)
			return err
		})

		for _, err := range errs {
			madeRefusedFor(t, err, connect.CodeUnauthenticated, refusal.SetupCodeWrong)
		}
		assert.Len(t, b.noted("wrong"), 10)
		_, err := b.typesCode(ctx, name, code)
		madeRefusedFor(t, err, connect.CodeUnauthenticated, refusal.SetupCodeWrong)
	})
}

func TestFinishSetUp(t *testing.T) {
	t.Parallel()

	t.Run("one event of a new account", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID := b.aliceIn(ctx, t, acme.ID)
		assert.Equal(t, 1, b.made(userID))
		b.passes(madeHour)
		_, err := b.s.ResetAccount(ctx, ToReset{TenantID: acme.ID, UserID: userID, Delivery: "alice@acme.example"})
		require.NoError(t, err)

		_, err = b.opensLink(ctx, t, b.lastLink(t, setUpMail), madeSecret)

		require.NoError(t, err)
		assert.Equal(t, 1, b.made(userID), "it is no new account after a reset")
	})

	t.Run("the name they type", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, token := b.madeAlice(ctx, t, acme.ID)
		inv, err := b.s.Named(ctx, token)
		require.NoError(t, err)

		_, err = b.s.finishSetUp(ctx, *inv, ToSignUp{Name: "Alice\nAmes", Password: madeSecret})
		madeRefusedFor(t, err, connect.CodeInvalidArgument, refusal.InvitationNameInvalid)
		in, err := b.s.finishSetUp(ctx, *inv, ToSignUp{Name: " Alice B. Ames ", Password: madeSecret})

		require.NoError(t, err)
		assert.Equal(t, "Alice B. Ames", in.User.Name)
		assert.Equal(t, "Alice B. Ames", b.account(ctx, t, userID).Name)
	})

	t.Run("twice at once", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, token := b.madeAlice(ctx, t, acme.ID)
		inv, err := b.s.Named(ctx, token)
		require.NoError(t, err)
		passwords := []string{"the first password", "the second password"}

		errs := madeAtOnce(len(passwords), func(i int) error {
			_, err := b.s.finishSetUp(ctx, *inv, ToSignUp{Password: passwords[i]})
			return err
		})

		won := 0
		if errs[0] != nil {
			won = 1
		}
		require.NoError(t, errs[won])
		madeRefusedFor(t, errs[1-won], connect.CodeFailedPrecondition, refusal.SetupNotOpen)
		assert.Equal(t, "hash of "+passwords[won], b.account(ctx, t, userID).PasswordHash)
		assert.Len(t, b.sessions(), 1)
	})

	for name, status := range map[string]string{"suspended": identity.PlaceSuspended, "paused": identity.PlacePaused} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, _ := newMadeCompany(t)
			userID, token := b.madeAlice(ctx, t, acme.ID)
			b.placed(ctx, t, acme.ID, userID, status)

			in, err := b.opensLink(ctx, t, token, madeSecret)

			madeRefusedFor(t, err, connect.CodePermissionDenied, refusal.MemberSuspended)
			assert.Empty(t, in.Session.SID)
			assert.Empty(t, b.sessions())
			assert.Equal(t, "hash of "+madeSecret, b.account(ctx, t, userID).PasswordHash, "the password is kept")
			assert.Equal(t, status, b.place(ctx, t, acme.ID, userID).Status)
			assert.Empty(t, b.openSetups(ctx, t, acme.ID, userID), "the link is used up")
		})
	}

	t.Run("a place that never began", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, token := b.madeAlice(ctx, t, acme.ID)
		b.placed(ctx, t, acme.ID, userID, identity.PlacePending)

		_, err := b.opensLink(ctx, t, token, madeSecret)

		require.NoError(t, err)
		place := b.place(ctx, t, acme.ID, userID)
		assert.Equal(t, identity.PlaceActive, place.Status)
		assert.Equal(t, identity.RoleMember, place.Role)
		assert.Len(t, b.sessions(), 1)
	})

	t.Run("removed", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, token := b.madeAlice(ctx, t, acme.ID)
		inv, err := b.s.Named(ctx, token)
		require.NoError(t, err)
		require.NoError(t, b.s.End(ctx, acme.ID, userID))

		_, err = b.s.finishSetUp(ctx, *inv, ToSignUp{Password: madeSecret})

		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.SetupNotOpen)
		assert.Nil(t, b.place(ctx, t, acme.ID, userID))
		assert.Equal(t, identity.StatusInvited, b.account(ctx, t, userID).Status)
	})

	t.Run("a password that is too weak", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		_, token := b.madeAlice(ctx, t, acme.ID)

		_, err := b.opensLink(ctx, t, token, "short")
		madeRefusedFor(t, err, connect.CodeInvalidArgument, refusal.PasswordTooWeak)
		_, err = b.opensLink(ctx, t, token, madeSecret)
		require.NoError(t, err, "the link is still open")
	})

	t.Run("a password shorter than the company takes", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, token := b.madeAlice(ctx, t, acme.ID)
		b.refuses["fit"] = identity.Refuse(connect.CodeInvalidArgument, refusal.PasswordTooWeak, "Your organization asks for a longer password.")

		_, err := b.opensLink(ctx, t, token, madeSecret)

		assert.Equal(t, b.refuses["fit"], err)
		assert.Len(t, b.openSetups(ctx, t, acme.ID, userID), 1)
	})

	t.Run("no session can be opened", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, token := b.madeAlice(ctx, t, acme.ID)
		b.refuses["open"] = errors.New("the session cannot be kept")

		_, err := b.opensLink(ctx, t, token, madeSecret)

		require.ErrorIs(t, err, b.refuses["open"])
		assert.Equal(t, identity.StatusInvited, b.account(ctx, t, userID).Status)
		assert.Len(t, b.openSetups(ctx, t, acme.ID, userID), 1)
		assert.Zero(t, b.made(userID))
	})
}

func TestASetUpIsWrittenDown(t *testing.T) {
	t.Parallel()
	b, ctx, acme, _ := newMadeCompany(t)
	userID, token := b.madeAlice(ctx, t, acme.ID)
	link := b.openSetups(ctx, t, acme.ID, userID)
	require.Len(t, link, 1)
	_, err := b.opensLink(ctx, t, token, madeSecret)
	require.NoError(t, err)
	b.passes(madeHour)
	handed := b.nextCode(ctx, t, acme.ID, userID)
	code := b.openSetups(ctx, t, acme.ID, userID)
	require.Len(t, code, 1)
	_, err = b.typesCode(ctx, "alice@acme.example", handed)
	require.NoError(t, err)

	lines := b.linesOf(accountSetUp)

	require.Len(t, lines, 2)
	for i, want := range []setUpLine{
		{Way: byLink, FirstSetUp: true, InvitationID: link[0].ID, MembershipStatus: identity.PlaceActive},
		{Way: byCode, InvitationID: code[0].ID, MembershipStatus: identity.PlaceActive},
	} {
		var said setUpLine
		require.NoError(t, json.Unmarshal(lines[i].Details, &said))
		assert.Equal(t, want, said)
		assert.Equal(t, acme.ID, lines[i].TenantID)
		assert.Equal(t, userID, lines[i].Actor, "nobody is signed in yet, and it was the holder")
		assert.Equal(t, userID, lines[i].Target)
		assert.True(t, lines[i].Success)
	}
}

// proves is SetUpByProof as a sign-in calls it: by nobody who is signed in, with the account locked in a transaction.
func (b *madeBench) proves(ctx context.Context, t *testing.T, userID, address string) (opened bool, err error) {
	t.Helper()
	name, err := b.d.People.Typed(ctx, identity.KindEmail, address)
	require.NoError(t, err)
	err = b.db.InTx(madeAs(ctx, ""), func(ctx context.Context) error {
		if _, err := b.d.People.Lock(ctx, userID); err != nil {
			return err
		}
		opened, err = b.s.SetUpByProof(ctx, userID, name)
		return err
	})
	return opened, err
}

// arrivesBob makes bob@acme.example as a company's directory does, without a link, and with a place in this state.
func (b *madeBench) arrivesBob(ctx context.Context, t *testing.T, tenantID, status string) (userID string) {
	t.Helper()
	name, err := b.d.People.Typed(ctx, identity.KindEmail, "bob@acme.example")
	require.NoError(t, err)
	u, err := b.d.Accounts.Make(ctx, identity.NewAccount{
		Names: []identity.Name{name}, Profile: identity.Profile{Name: "Bob Baker"}, TenantID: tenantID, Status: identity.StatusInvited,
	})
	require.NoError(t, err)
	held, err := b.d.Accounts.Holder(ctx, name)
	require.NoError(t, err)
	require.NotNil(t, held)
	_, err = b.s.Join(ctx, identity.NewPlace{
		TenantID: tenantID, UserID: u.ID, IdentifierID: held.ID, Source: identity.ByDirectory, Role: identity.RoleMember,
	})
	require.NoError(t, err)
	if status != identity.PlaceActive {
		b.placed(ctx, t, tenantID, u.ID, status)
	}
	return u.ID
}

func TestSetUpByProof(t *testing.T) {
	t.Parallel()
	const alice, bob = "alice@acme.example", "bob@acme.example"

	for name, status := range map[string]string{
		"made by a directory":      identity.PlaceActive,
		"a place that never began": identity.PlacePending,
		"a place not used yet":     identity.PlaceInactive,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, _ := newMadeCompany(t)
			userID := b.arrivesBob(ctx, t, acme.ID, status)

			opened, err := b.proves(ctx, t, userID, bob)

			require.NoError(t, err)
			assert.True(t, opened)
			u := b.account(ctx, t, userID)
			assert.Equal(t, identity.StatusActive, u.Status)
			assert.Empty(t, u.PasswordHash)
			assert.Equal(t, "Bob Baker", u.Name)
			assert.Equal(t, 1, b.made(userID))
			place := b.place(ctx, t, acme.ID, userID)
			assert.Equal(t, identity.PlaceActive, place.Status)
			assert.Equal(t, identity.RoleMember, place.Role)
			assert.Equal(t, []string{userID}, b.noted("right"))
			assert.Empty(t, b.sessions(), "whoever called opens the session")
			lines := b.linesOf(accountSetUp)
			require.Len(t, lines, 1)
			assert.JSONEq(t, `{"way":"by_proof","first_set_up":true,"membership_status":"active"}`, string(lines[0].Details))
			assert.Equal(t, []string{acme.ID, userID, userID}, []string{lines[0].TenantID, lines[0].Actor, lines[0].Target})
		})
	}

	t.Run("made by an admin, with a link still open", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, token := b.madeAlice(ctx, t, acme.ID)
		link := b.openSetups(ctx, t, acme.ID, userID)
		require.Len(t, link, 1)

		opened, err := b.proves(ctx, t, userID, alice)

		require.NoError(t, err)
		assert.True(t, opened)
		kept, err := b.d.TenantInvitations.Get(ctx, link[0].ProjectID, link[0].ID)
		require.NoError(t, err)
		assert.Equal(t, identity.InvitationAccepted, kept.Status)
		assert.Contains(t, string(b.linesOf(accountSetUp)[0].Details), link[0].ID)
		_, err = b.opensLink(ctx, t, token, madeSecret)
		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.SetupNotOpen)
		assert.Empty(t, b.account(ctx, t, userID).PasswordHash)
	})

	t.Run("whoever made it has left, or its link ran out", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		adminID := b.person(ctx, t, "Adam", "adam@acme.example")
		b.joins(ctx, t, acme.ID, adminID, identity.RoleAdmin)
		userID, _ := b.madeAlice(madeAs(ctx, adminID), t, acme.ID)
		require.NoError(t, b.s.End(ctx, acme.ID, adminID))
		b.passes(8 * madeDay)

		opened, err := b.proves(ctx, t, userID, alice)

		require.NoError(t, err)
		assert.True(t, opened, "the company vouches for it with its domain and the place")
	})

	for name, tt := range map[string]struct {
		name  string
		spoil func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string)
	}{
		"a name of somebody else": {name: "olive@acme.example"},
		"a name nobody has":       {name: "nobody@acme.example"},
		"it is open already": {spoil: func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, _ string) {
			t.Helper()
			_, err := b.opensLink(ctx, t, b.lastLink(t, setUpMail), madeSecret)
			require.NoError(t, err)
		}},
		"it was started again": {spoil: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
			t.Helper()
			_, err := b.opensLink(ctx, t, b.lastLink(t, setUpMail), madeSecret)
			require.NoError(t, err)
			b.nextCode(ctx, t, acme.ID, userID)
		}},
		"the name only recovers the account": {spoil: func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID string) {
			t.Helper()
			b.write(ctx, t, `UPDATE identifiers SET use = 'recovery' WHERE project_id = $1 AND user_id = $2 AND kind = 'email'`, userID)
		}},
		"the address is switched off": {spoil: func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID string) {
			t.Helper()
			b.write(ctx, t, `UPDATE identifiers SET state = 'suspended' WHERE project_id = $1 AND user_id = $2 AND kind = 'email'`, userID)
		}},
		"the domain was given up": {spoil: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _ string) {
			t.Helper()
			gone, err := b.domains.Delete(ctx, acme.ID+"-acme.example")
			require.NoError(t, err)
			require.True(t, gone)
		}},
		"the company is suspended": {spoil: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _ string) {
			t.Helper()
			b.turns(ctx, t, acme.ID, "suspended")
		}},
		"such accounts are not admitted any more": {spoil: func(_ context.Context, _ *testing.T, b *madeBench, _ identity.Tenant, _ string) {
			b.notAdmitted = true
		}},
		"the place was taken away": {spoil: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
			t.Helper()
			require.NoError(t, b.s.End(ctx, acme.ID, userID))
		}},
		"the place was suspended": {spoil: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
			t.Helper()
			require.NoError(t, b.s.Stop(ctx, acme.ID, userID))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, _ := newMadeCompany(t)
			userID, _ := b.madeAlice(ctx, t, acme.ID)
			if tt.spoil != nil {
				tt.spoil(ctx, t, b, acme, userID)
			}
			account, open, lines := b.account(ctx, t, userID), b.openSetups(ctx, t, acme.ID, userID), len(b.linesOf(accountSetUp))
			place := b.place(ctx, t, acme.ID, userID)

			opened, err := b.proves(ctx, t, userID, cmp.Or(tt.name, alice))

			require.NoError(t, err)
			assert.False(t, opened)
			assert.Equal(t, account, b.account(ctx, t, userID))
			assert.Equal(t, open, b.openSetups(ctx, t, acme.ID, userID))
			assert.Equal(t, place, b.place(ctx, t, acme.ID, userID))
			assert.Len(t, b.linesOf(accountSetUp), lines)
		})
	}

	t.Run("no account", func(t *testing.T) {
		t.Parallel()
		b, ctx, _, _ := newMadeCompany(t)
		for _, userID := range []string{"", "nobody"} {
			opened, err := b.s.SetUpByProof(ctx, userID, identity.Name{Kind: identity.KindEmail, Value: alice})
			require.NoError(t, err)
			assert.False(t, opened)
		}
	})

	t.Run("a fault undoes all of it", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, _ := b.madeAlice(ctx, t, acme.ID)
		b.refuses["audit"] = errors.New("the line cannot be kept")

		opened, err := b.proves(ctx, t, userID, alice)

		require.ErrorIs(t, err, b.refuses["audit"])
		assert.False(t, opened)
		assert.Equal(t, identity.StatusInvited, b.account(ctx, t, userID).Status)
		assert.Len(t, b.openSetups(ctx, t, acme.ID, userID), 1)
		assert.Zero(t, b.made(userID))
	})

	t.Run("two proofs at once", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, _ := b.madeAlice(ctx, t, acme.ID)
		opened := make([]bool, 2)

		errs := madeAtOnce(len(opened), func(i int) (err error) {
			opened[i], err = b.proves(ctx, t, userID, alice)
			return err
		})

		require.NoError(t, errors.Join(errs...))
		assert.NotEqual(t, opened[0], opened[1], "one of them opens it, and the other finds it open")
		assert.Equal(t, 1, b.made(userID))
		assert.Len(t, b.linesOf(accountSetUp), 1)
	})

	t.Run("a proof and the link at once", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, token := b.madeAlice(ctx, t, acme.ID)
		inv, err := b.s.Named(ctx, token)
		require.NoError(t, err)
		require.NotNil(t, inv)
		var opened bool

		errs := madeAtOnce(2, func(i int) (err error) {
			if i == 0 {
				opened, err = b.proves(ctx, t, userID, alice)
				return err
			}
			_, err = b.s.finishSetUp(madeAs(ctx, ""), *inv, ToSignUp{Password: madeSecret})
			return err
		})

		require.NoError(t, errs[0])
		if opened {
			madeRefusedFor(t, errs[1], connect.CodeFailedPrecondition, refusal.SetupNotOpen)
		} else {
			require.NoError(t, errs[1])
		}
		assert.Equal(t, 1, b.made(userID))
		assert.Equal(t, opened, b.account(ctx, t, userID).PasswordHash == "")
	})
}

func TestOpensByProof(t *testing.T) {
	t.Parallel()
	type parts struct {
		company identity.Tenant
		place   identity.TenantMembership
		domains []identity.Domain
		domain  string
	}
	for name, tt := range map[string]struct {
		change func(p *parts)
		opens  bool
	}{
		"all":                               {change: func(*parts) {}, opens: true},
		"a company nobody claimed yet":      {change: func(p *parts) { p.company.Status = "latent" }, opens: true},
		"a place that never began":          {change: func(p *parts) { p.place.Status = identity.PlacePending }, opens: true},
		"a place not used yet":              {change: func(p *parts) { p.place.Status = identity.PlaceInactive }, opens: true},
		"a moment before the place ends":    {change: func(p *parts) { p.place.EndsAtMs = madeNow + 1 }, opens: true},
		"a place that ends now":             {change: func(p *parts) { p.place.EndsAtMs = madeNow }},
		"a place that is suspended":         {change: func(p *parts) { p.place.Status = identity.PlaceSuspended }},
		"a place that is paused":            {change: func(p *parts) { p.place.Status = identity.PlacePaused }},
		"a suspended company":               {change: func(p *parts) { p.company.Status = "suspended" }},
		"no domain":                         {change: func(p *parts) { p.domains = nil }},
		"a domain that is verified no more": {change: func(p *parts) { p.domains[0].Status = "pending" }},
		"an address on another domain":      {change: func(p *parts) { p.domain = "beta.example" }},
		"a number":                          {change: func(p *parts) { p.domain = "" }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := parts{
				company: identity.Tenant{ID: "acme", Status: "claimed"},
				place:   identity.TenantMembership{Status: identity.PlaceActive},
				domains: []identity.Domain{{ID: "1", Domain: "acme.example", Status: "verified"}},
				domain:  "acme.example",
			}
			tt.change(&p)
			assert.Equal(t, tt.opens, opensByProof(p.company, p.place, p.domains, p.domain, madeNow))
		})
	}
}

func TestCanSetUp(t *testing.T) {
	t.Parallel()
	type parts struct {
		inv     identity.TenantInvitation
		u       *identity.User
		place   *identity.TenantMembership
		company identity.Tenant
		domains []identity.Domain
		nowMs   int64
	}
	for name, tt := range map[string]struct {
		change func(p *parts)
		can    bool
	}{
		"all":                               {change: func(*parts) {}, can: true},
		"a company nobody claimed yet":      {change: func(p *parts) { p.company.Status = "latent" }, can: true},
		"a place that is suspended":         {change: func(p *parts) { p.place.Status = identity.PlaceSuspended }, can: true},
		"a moment before it ends":           {change: func(p *parts) { p.nowMs = p.inv.ExpiresAtMs - 1 }, can: true},
		"at the very moment it ends":        {change: func(p *parts) { p.nowMs = p.inv.ExpiresAtMs }},
		"an invitation for no account":      {change: func(p *parts) { p.inv.UserID = "" }},
		"used":                              {change: func(p *parts) { p.inv.Status = identity.InvitationAccepted }},
		"revoked":                           {change: func(p *parts) { p.inv.Status = identity.InvitationRevoked }},
		"no account":                        {change: func(p *parts) { p.u = nil }},
		"another account":                   {change: func(p *parts) { p.u.ID = "bob" }},
		"an account that does not wait":     {change: func(p *parts) { p.u.Status = identity.StatusActive }},
		"an account of another company":     {change: func(p *parts) { p.u.ManagedByTenantID = "beta" }},
		"an account its holder made":        {change: func(p *parts) { p.u.ManagedByTenantID = "" }},
		"a link sent before the last one":   {change: func(p *parts) { p.u.SetupEpoch++ }},
		"no place":                          {change: func(p *parts) { p.place = nil }},
		"a suspended company":               {change: func(p *parts) { p.company.Status = "suspended" }},
		"no domain":                         {change: func(p *parts) { p.domains = nil }},
		"a domain that is verified no more": {change: func(p *parts) { p.domains[0].Status = "pending" }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := parts{
				inv: identity.TenantInvitation{
					UserID: "alice", Email: "alice@acme.example", Status: identity.InvitationPending, SetupEpoch: 2, ExpiresAtMs: madeNow + madeHour,
				},
				u:       &identity.User{ID: "alice", Status: identity.StatusInvited, ManagedByTenantID: "acme", SetupEpoch: 2},
				place:   &identity.TenantMembership{Status: identity.PlaceActive},
				company: identity.Tenant{ID: "acme", Status: "claimed"},
				domains: []identity.Domain{{ID: "1", Domain: "acme.example", Status: "verified"}},
				nowMs:   madeNow,
			}
			tt.change(&p)
			assert.Equal(t, tt.can, canSetUp(p.inv, p.u, p.place, p.company, p.domains, p.nowMs))
		})
	}
}

func TestNewCode(t *testing.T) {
	t.Parallel()
	code, hash := newCode()
	assert.Len(t, code, codeLength)
	assert.Equal(t, tokenHash(code), hash)
	assert.Equal(t, code, codeTyped(code), "a code is typed as it is printed")
	other, _ := newCode()
	assert.NotEqual(t, code, other)

	seen := map[rune]int{}
	for range 10_000 {
		code, _ := newCode()
		for _, letter := range code {
			seen[letter]++
		}
	}
	assert.Len(t, seen, len(codeLetters))
	for letter := range seen {
		assert.Contains(t, codeLetters, string(letter))
	}
}

func TestCodeTyped(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ typed, code string }{
		"as printed":               {"ABCD2345WXYZ", "ABCD2345WXYZ"},
		"small letters":            {"abcd2345wxyz", "ABCD2345WXYZ"},
		"in groups of four":        {" abcd 2345-wxyz\n", "ABCD2345WXYZ"},
		"a letter that is in none": {"abcd-0l1i", "ABCD0L1I"},
		"nothing":                  {" - ", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.code, codeTyped(tt.typed))
		})
	}
}
