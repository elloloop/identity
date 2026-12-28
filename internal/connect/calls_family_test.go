package connect

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/family"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/idv"
	"github.com/elloloop/identity/pkg/passwords"
)

// familyCallsAsk makes one call, and returns the message it is answered with.
func familyCallsAsk[Q, A any](
	ctx context.Context, call func(context.Context, *connect.Request[Q]) (*connect.Response[A], error), msg *Q,
) (*A, error) {
	resp, err := call(ctx, connect.NewRequest(msg))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// whole is how a child of 8 that has a username and nothing else to be reached by is shown to who may read all of it.
func (b *familyCallsBench) whole(childID, username string, at *timestamppb.Timestamp) *identitypb.User {
	child := b.summary(childID, username, at)
	child.DateOfBirthUnixMs, child.DateOfBirthMs = b.born(8), *b.born(8)
	return child
}

// summary is how the same child is shown in a list.
func (*familyCallsBench) summary(childID, username string, at *timestamppb.Timestamp) *identitypb.User {
	return &identitypb.User{
		Id: childID, Username: username, Name: "Robin", AvatarUrl: familyCallsPicture, Market: "GB",
		Role: "member", EffectiveRole: "member", Kind: identitypb.UserKind_USER_KIND_HUMAN,
		Status: identitypb.UserStatus_USER_STATUS_ACTIVE, IsMinor: true, AgeBand: identitypb.AgeBand_AGE_BAND_CHILD,
		CreatedAt: at, UpdatedAt: at,
	}
}

// parent is how a grown-up is shown in a list.
func (b *familyCallsBench) parent(userID, name string) *identitypb.User {
	return &identitypb.User{
		Id: userID, Name: name, Role: "member", EffectiveRole: "member", Kind: identitypb.UserKind_USER_KIND_HUMAN,
		Status: identitypb.UserStatus_USER_STATUS_ACTIVE, AgeBand: identitypb.AgeBand_AGE_BAND_ADULT,
		CreatedAt: b.before(), UpdatedAt: b.before(),
	}
}

// own is how somebody whose date of birth was just kept is shown to themselves.
func (b *familyCallsBench) own(userID, name, number string, dateOfBirthMs int64) *identitypb.User {
	u, provedAt := b.parent(userID, name), b.clock.Load()-familyCallsMinute
	u.Email, u.EmailVerified, u.EmailVerifiedAt = name+"@acme.example", true, provedAt
	u.PhoneNumber, u.PhoneVerified, u.PhoneVerifiedAt = number, true, provedAt
	u.DateOfBirthUnixMs, u.DateOfBirthMs, u.UpdatedAt = &dateOfBirthMs, dateOfBirthMs, b.now()
	return u
}

// consent is how a consent is shown that somebody with a proved phone gave.
func (*familyCallsBench) consent(id, childID, guardianID string, at *timestamppb.Timestamp) *identitypb.ConsentRecord {
	return &identitypb.ConsentRecord{
		Id: id, ChildUserId: childID, ConsentingUserId: guardianID, PolicyVersion: familyCallsPolicy, GrantedAt: at,
		VerificationFactors: []identitypb.ParentalConsentVerificationFactor{
			identitypb.ParentalConsentVerificationFactor_PARENTAL_CONSENT_VERIFICATION_FACTOR_VERIFIED_PHONE,
		},
		SteppedUp: true, ConsentIp: familyCallsNetwork, ConsentUserAgent: familyCallsUserAgent,
	}
}

func TestCreateManagedChildAccountCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.CreateManagedChildAccountRequest{},
		"username", "display_name", "date_of_birth_ms", "date_of_birth_unix_ms", "market", "avatar_url", "password",
		"passkey_enrolment", "policy_version", "step_up_password", "step_up_passkey", "tenant_id", "client_request_id")

	t.Run("a child with a password", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		b.rules.Markets = map[string]family.Thresholds{"GB": {ChildMaxAge: 12, AdultAge: 18}}
		alice := b.grownUp(ctx, t, "alice")

		resp, err := b.CreateManagedChildAccount(familyCallsAs(ctx, alice), connect.NewRequest(b.newChild("robin")))
		require.NoError(t, err)
		assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"))
		robin, consentID := resp.Msg.GetChild().GetId(), resp.Msg.GetConsent().GetId()
		require.NotEmpty(t, robin)
		require.NotEmpty(t, consentID)
		consent := b.consent(consentID, robin, alice, b.now())
		consent.Market = "GB"
		callsSame(t, &identitypb.CreateManagedChildAccountResponse{Child: b.whole(robin, "robin", b.now()), Consent: consent}, resp.Msg)

		assert.Equal(t, []string{robin}, b.children(ctx, t, alice))
		assert.True(t, passwords.Verify(familyCallsRobins, b.user(ctx, t, robin).PasswordHash))
		assert.Empty(t, b.members.joined)
		b.unsaid(ctx, t, nil, familyCallsRobins, familyCallsAlices)
	})

	t.Run("a child with a passkey", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice := b.grownUp(ctx, t, "alice")
		req := b.newChild("robin")
		req.Password, req.PasskeyEnrolment = "", true
		req.StepUpPassword, req.StepUpPasskey = "", b.approves("guardian.create_child", "")

		made, err := familyCallsAsk(familyCallsAs(ctx, alice), b.CreateManagedChildAccount, req)
		require.NoError(t, err)
		assert.True(t, made.GetConsent().GetSteppedUp())
		assert.Empty(t, b.user(ctx, t, made.GetChild().GetId()).PasswordHash)
		holder, _, ok, err := b.family.Tickets.Read(ctx, "passkey_enrolment", made.GetEnrolmentToken())
		require.NoError(t, err)
		require.True(t, ok, "the ticket puts a passkey on the account")
		assert.Equal(t, made.GetChild().GetId(), holder)
		b.unsaid(ctx, t, nil, made.GetEnrolmentToken(), req.GetStepUpPasskey().GetCredentialJson())
	})

	t.Run("the date of birth in the older field", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		req := b.newChild("robin")
		req.DateOfBirthMs, req.DateOfBirthUnixMs = req.GetDateOfBirthUnixMs(), nil
		made, err := familyCallsAsk(familyCallsAs(ctx, b.grownUp(ctx, t, "alice")), b.CreateManagedChildAccount, req)
		require.NoError(t, err)
		callsSame(t, b.whole(made.GetChild().GetId(), "robin", b.now()), made.GetChild())
	})

	t.Run("a place in a company", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		req := b.newChild("robin")
		req.TenantId = "acme"
		made, err := familyCallsAsk(familyCallsAs(ctx, b.grownUp(ctx, t, "alice")), b.CreateManagedChildAccount, req)
		require.NoError(t, err)
		require.Len(t, b.members.joined, 1)
		place := b.members.joined[0]
		assert.NotEmpty(t, place.IdentifierID)
		place.IdentifierID = ""
		assert.Equal(t, identity.NewPlace{
			TenantID: "acme", UserID: made.GetChild().GetId(), Source: identity.ByAdding, Role: identity.RoleMember,
		}, place)
	})

	t.Run("sent again", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice := b.grownUp(ctx, t, "alice")
		as := familyCallsAs(ctx, alice)
		req := b.newChild("robin")
		req.Password, req.PasskeyEnrolment, req.ClientRequestId = "", true, "the-first-try"

		first, err := familyCallsAsk(as, b.CreateManagedChildAccount, req)
		require.NoError(t, err)
		second, err := familyCallsAsk(as, b.CreateManagedChildAccount, req)
		require.NoError(t, err)
		callsSame(t, first.GetChild(), second.GetChild())
		callsSame(t, first.GetConsent(), second.GetConsent())
		assert.NotEmpty(t, second.GetEnrolmentToken(), "the first may never have arrived")
		assert.Equal(t, []string{first.GetChild().GetId()}, b.children(ctx, t, alice))

		other := b.newChild("kim")
		other.ClientRequestId = "the-first-try"
		_, err = familyCallsAsk(as, b.CreateManagedChildAccount, other)
		familyCallsRefused(t, err, connect.CodeAlreadyExists, refusal.RequestIDReused)
		assert.Len(t, b.children(ctx, t, alice), 1)
	})

	for name, c := range map[string]struct {
		change func(b *familyCallsBench, req *identitypb.CreateManagedChildAccountRequest)
		code   connect.Code
		reason refusal.Reason
	}{
		"a username somebody has": {
			func(_ *familyCallsBench, req *identitypb.CreateManagedChildAccountRequest) { req.Username = "Robin" },
			connect.CodeAlreadyExists, refusal.UsernameTaken,
		},
		"two dates of birth that differ": {
			func(b *familyCallsBench, req *identitypb.CreateManagedChildAccountRequest) {
				req.DateOfBirthMs = *b.born(9)
			},
			connect.CodeInvalidArgument, refusal.DateOfBirthInvalid,
		},
		"an adult's date of birth": {
			func(b *familyCallsBench, req *identitypb.CreateManagedChildAccountRequest) {
				req.DateOfBirthUnixMs = b.born(30)
			},
			connect.CodeFailedPrecondition, refusal.ChildNotMinor,
		},
		"a wrong password of the guardian": {
			func(_ *familyCallsBench, req *identitypb.CreateManagedChildAccountRequest) {
				req.StepUpPassword = "Alices-password-8"
			},
			connect.CodeUnauthenticated, refusal.GuardianStepUpFailed,
		},
		"a weak password for the child": {
			func(_ *familyCallsBench, req *identitypb.CreateManagedChildAccountRequest) {
				req.Password = "robins-weak-one"
			},
			connect.CodeInvalidArgument, refusal.PasswordTooWeak,
		},
		"a password and a passkey": {
			func(_ *familyCallsBench, req *identitypb.CreateManagedChildAccountRequest) {
				req.PasskeyEnrolment = true
			},
			connect.CodeInvalidArgument, refusal.ChildRequestInvalid,
		},
		"no version of the policy": {
			func(_ *familyCallsBench, req *identitypb.CreateManagedChildAccountRequest) { req.PolicyVersion = " " },
			connect.CodeInvalidArgument, refusal.ChildRequestInvalid,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newFamilyCallsBench(t)
			b.child(ctx, t, "robin")
			alice := b.grownUp(ctx, t, "alice")
			req := b.newChild("kim")
			c.change(b, req)
			made, err := familyCallsAsk(familyCallsAs(ctx, alice), b.CreateManagedChildAccount, req)
			familyCallsRefused(t, err, c.code, c.reason)
			assert.Nil(t, made)
			assert.Empty(t, b.children(ctx, t, alice))
			b.unsaid(ctx, t, err, req.GetPassword(), req.GetStepUpPassword())
		})
	}
}

func TestGetManagedChildProfileCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.GetManagedChildProfileRequest{}, "child_user_id", "step_up_password", "step_up_passkey")
	familyCallsGuarded(t, "guardian.view_child", func(
		ctx context.Context, b *familyCallsBench, childID, password string, passkey *identitypb.PasskeyReauthentication,
	) error {
		_, err := familyCallsAsk(ctx, b.GetManagedChildProfile, &identitypb.GetManagedChildProfileRequest{
			ChildUserId: childID, StepUpPassword: password, StepUpPasskey: passkey,
		})
		return err
	})

	t.Run("the whole account", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice := b.grownUp(ctx, t, "alice")
		robin := b.child(ctx, t, "robin", func(u *identity.User) {
			u.Email, u.PhoneNumber = "robin@acme.example", "+15550199"
		})
		b.guards(ctx, t, alice, robin)

		got, err := familyCallsAsk(familyCallsAs(ctx, alice), b.GetManagedChildProfile,
			&identitypb.GetManagedChildProfileRequest{ChildUserId: robin, StepUpPassword: familyCallsAlices})
		require.NoError(t, err)
		want, provedAt := b.whole(robin, "robin", b.before()), b.clock.Load()-familyCallsMinute
		want.Email, want.EmailVerified, want.EmailVerifiedAt = "robin@acme.example", true, provedAt
		want.PhoneNumber, want.PhoneVerified, want.PhoneVerifiedAt = "+15550199", true, provedAt
		callsSame(t, want, got.GetChild())
	})
}

func TestSetManagedChildPasswordCall(t *testing.T) {
	t.Parallel()
	const chosen = "Robins-password-8 " // The space is part of it.
	familyCallsKnown(t, &identitypb.SetManagedChildPasswordRequest{},
		"child_user_id", "new_password", "step_up_password", "step_up_passkey")
	familyCallsGuarded(t, "guardian.set_child_password", func(
		ctx context.Context, b *familyCallsBench, childID, password string, passkey *identitypb.PasskeyReauthentication,
	) error {
		_, err := familyCallsAsk(ctx, b.SetManagedChildPassword, &identitypb.SetManagedChildPasswordRequest{
			ChildUserId: childID, NewPassword: chosen, StepUpPassword: password, StepUpPasskey: passkey,
		})
		return err
	})

	t.Run("each password in its place", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice, robin := b.household(ctx, t)
		_, err := familyCallsAsk(familyCallsAs(ctx, alice), b.SetManagedChildPassword, &identitypb.SetManagedChildPasswordRequest{
			ChildUserId: robin, NewPassword: chosen, StepUpPassword: familyCallsAlices,
		})
		require.NoError(t, err)
		assert.True(t, passwords.Verify(chosen, b.user(ctx, t, robin).PasswordHash))
		assert.False(t, passwords.Verify(strings.TrimSpace(chosen), b.user(ctx, t, robin).PasswordHash))
		assert.True(t, passwords.Verify(familyCallsAlices, b.user(ctx, t, alice).PasswordHash))
		assert.Equal(t, []familyCallsEnded{{robin, identity.End{Why: "password_changed", By: alice}}}, b.ending.ended)
		assert.Len(t, b.told(ctx, t, audit.EventGuardianChildPasswordSet), 1)
		b.unsaid(ctx, t, nil, strings.TrimSpace(chosen), familyCallsAlices)
	})

	t.Run("a weak password", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice, robin := b.household(ctx, t)
		_, err := familyCallsAsk(familyCallsAs(ctx, alice), b.SetManagedChildPassword, &identitypb.SetManagedChildPasswordRequest{
			ChildUserId: robin, NewPassword: "robins-weak-one", StepUpPassword: familyCallsAlices,
		})
		familyCallsRefused(t, err, connect.CodeInvalidArgument, refusal.PasswordTooWeak)
		assert.True(t, passwords.Verify(familyCallsRobins, b.user(ctx, t, robin).PasswordHash))
		assert.Empty(t, b.ending.ended)
		b.unsaid(ctx, t, err, "robins-weak-one", familyCallsAlices)
	})
}

func TestSetManagedChildUsernameCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.SetManagedChildUsernameRequest{},
		"child_user_id", "username", "step_up_password", "step_up_passkey")
	familyCallsGuarded(t, "guardian.set_child_username", func(
		ctx context.Context, b *familyCallsBench, childID, password string, passkey *identitypb.PasskeyReauthentication,
	) error {
		_, err := familyCallsAsk(ctx, b.SetManagedChildUsername, &identitypb.SetManagedChildUsernameRequest{
			ChildUserId: childID, Username: "robin.b", StepUpPassword: password, StepUpPasskey: passkey,
		})
		return err
	})

	t.Run("another name", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice, robin := b.household(ctx, t)
		got, err := familyCallsAsk(familyCallsAs(ctx, alice), b.SetManagedChildUsername, &identitypb.SetManagedChildUsernameRequest{
			ChildUserId: robin, Username: " Robin.B ", StepUpPassword: familyCallsAlices,
		})
		require.NoError(t, err)
		callsSame(t, b.whole(robin, "robin.b", b.before()), got.GetChild())
		assert.Equal(t, "robin.b", b.user(ctx, t, robin).Username)
	})

	t.Run("a name somebody has", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice, robin := b.household(ctx, t)
		b.child(ctx, t, "kim")
		got, err := familyCallsAsk(familyCallsAs(ctx, alice), b.SetManagedChildUsername, &identitypb.SetManagedChildUsernameRequest{
			ChildUserId: robin, Username: "kim", StepUpPassword: familyCallsAlices,
		})
		familyCallsRefused(t, err, connect.CodeAlreadyExists, refusal.UsernameTaken)
		assert.Nil(t, got)
		assert.Equal(t, "robin", b.user(ctx, t, robin).Username)
	})
}

func TestRevokeManagedChildSessionsCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.RevokeManagedChildSessionsRequest{}, "child_user_id", "step_up_password", "step_up_passkey")
	send := func(
		ctx context.Context, b *familyCallsBench, childID, password string, passkey *identitypb.PasskeyReauthentication,
	) error {
		_, err := familyCallsAsk(ctx, b.RevokeManagedChildSessions, &identitypb.RevokeManagedChildSessionsRequest{
			ChildUserId: childID, StepUpPassword: password, StepUpPasskey: passkey,
		})
		return err
	}
	familyCallsGuarded(t, "guardian.revoke_child_sessions", send)

	t.Run("two open, and then none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice, robin := b.household(ctx, t)
		b.ending.open[robin] = 2
		require.NoError(t, send(familyCallsAs(ctx, alice), b, robin, familyCallsAlices, nil))
		require.NoError(t, send(familyCallsAs(ctx, alice), b, robin, familyCallsAlices, nil), "none open is no refusal")
		ended := familyCallsEnded{robin, identity.End{Why: "signed_out_everywhere", By: alice}}
		assert.Equal(t, []familyCallsEnded{ended, ended}, b.ending.ended)
		assert.ElementsMatch(t, []map[string]any{{"sessions": 2.0}, {"sessions": 0.0}},
			b.told(ctx, t, audit.EventGuardianChildSessionsRevoked))
	})
}

func TestDeactivateManagedChildAccountCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.DeactivateManagedChildAccountRequest{},
		"child_user_id", "reason", "step_up_password", "step_up_passkey")
	familyCallsGuarded(t, "guardian.deactivate_child", func(
		ctx context.Context, b *familyCallsBench, childID, password string, passkey *identitypb.PasskeyReauthentication,
	) error {
		_, err := familyCallsAsk(ctx, b.DeactivateManagedChildAccount, &identitypb.DeactivateManagedChildAccountRequest{
			ChildUserId: childID, StepUpPassword: password, StepUpPasskey: passkey,
		})
		return err
	})

	t.Run("switched off, and again", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice, robin := b.household(ctx, t)
		for _, reason := range []string{"a lost tablet", "still lost"} {
			_, err := familyCallsAsk(familyCallsAs(ctx, alice), b.DeactivateManagedChildAccount,
				&identitypb.DeactivateManagedChildAccountRequest{ChildUserId: robin, Reason: reason, StepUpPassword: familyCallsAlices})
			require.NoError(t, err)
			assert.Equal(t, identity.StatusDeactivated, b.user(ctx, t, robin).Status)
		}
		assert.ElementsMatch(t, []map[string]any{{"reason": "a lost tablet"}, {"reason": "still lost", "unchanged": true}},
			b.told(ctx, t, audit.EventGuardianChildDeactivated))
	})
}

func TestReactivateManagedChildAccountCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.ReactivateManagedChildAccountRequest{}, "child_user_id", "step_up_password", "step_up_passkey")
	send := func(
		ctx context.Context, b *familyCallsBench, childID, password string, passkey *identitypb.PasskeyReauthentication,
	) error {
		_, err := familyCallsAsk(ctx, b.ReactivateManagedChildAccount, &identitypb.ReactivateManagedChildAccountRequest{
			ChildUserId: childID, StepUpPassword: password, StepUpPasskey: passkey,
		})
		return err
	}
	familyCallsGuarded(t, "guardian.reactivate_child", send)

	t.Run("switched on, and again", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice := b.grownUp(ctx, t, "alice")
		robin := b.child(ctx, t, "robin", func(u *identity.User) { u.Status = identity.StatusDeactivated })
		b.guards(ctx, t, alice, robin)
		for range 2 {
			require.NoError(t, send(familyCallsAs(ctx, alice), b, robin, familyCallsAlices, nil))
			assert.Equal(t, identity.StatusActive, b.user(ctx, t, robin).Status)
		}
	})

	t.Run("a child who waits for consent", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice, robin := b.waiting(ctx, t)
		b.guards(ctx, t, alice, robin)
		err := send(familyCallsAs(ctx, alice), b, robin, familyCallsAlices, nil)
		familyCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.ParentalConsentRequired)
		assert.Equal(t, identity.StatusPendingParentalConsent, b.user(ctx, t, robin).Status)
	})
}

func TestDeleteManagedChildAccountCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.DeleteManagedChildAccountRequest{}, "child_user_id", "step_up_password", "step_up_passkey")
	send := func(
		ctx context.Context, b *familyCallsBench, childID, password string, passkey *identitypb.PasskeyReauthentication,
	) error {
		_, err := familyCallsAsk(ctx, b.DeleteManagedChildAccount, &identitypb.DeleteManagedChildAccountRequest{
			ChildUserId: childID, StepUpPassword: password, StepUpPasskey: passkey,
		})
		return err
	}
	familyCallsGuarded(t, "guardian.delete_child", send)

	t.Run("deleted, and again", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice, robin := b.household(ctx, t)
		require.NoError(t, send(familyCallsAs(ctx, alice), b, robin, familyCallsAlices, nil))
		gone, err := store.NewUsers(b.db).Get(ctx, robin)
		require.NoError(t, err)
		assert.Nil(t, gone)

		require.NoError(t, send(familyCallsAs(ctx, alice), b, robin, familyCallsAlices, nil), "the answer may have been lost")
		assert.ElementsMatch(t, []map[string]any{{}, {"completion_replayed": true}}, b.told(ctx, t, audit.EventGuardianChildDeleted))
		familyCallsRefused(t, send(familyCallsAs(ctx, alice), b, robin, "Alices-password-8", nil),
			connect.CodeUnauthenticated, refusal.GuardianStepUpFailed)
	})
}

func TestListManagedChildrenCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.ListManagedChildrenRequest{}, "limit", "cursor")

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		b.household(ctx, t)
		got, err := familyCallsAsk(familyCallsAs(ctx, b.grownUp(ctx, t, "bob")), b.ListManagedChildren, &identitypb.ListManagedChildrenRequest{})
		require.NoError(t, err)
		callsSame(t, &identitypb.ListManagedChildrenResponse{}, got)
	})

	t.Run("two, a page each", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice := b.grownUp(ctx, t, "alice")
		want := map[string]*identitypb.User{}
		for i, name := range []string{"robin", "kim"} {
			// A list shows neither the address nor the number.
			id := b.child(ctx, t, name, func(u *identity.User) {
				u.Email, u.PhoneNumber = name+"@acme.example", fmt.Sprintf("+155501%02d", 90+i)
			})
			b.guards(ctx, t, alice, id)
			want[id] = b.summary(id, name, b.before())
		}
		all := familyCallsPages(t, func(cursor string) ([]*identitypb.User, string, error) {
			page, err := familyCallsAsk(familyCallsAs(ctx, alice), b.ListManagedChildren,
				&identitypb.ListManagedChildrenRequest{Limit: 1, Cursor: cursor})
			return page.GetChildren(), page.GetNextCursor(), err
		})
		require.Len(t, all, 2)
		assert.NotEqual(t, all[0].GetId(), all[1].GetId())
		for _, child := range all {
			callsSame(t, want[child.GetId()], child)
		}
	})

	t.Run("one who is grown up", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice, robin := b.household(ctx, t)
		b.guards(ctx, t, alice, b.child(ctx, t, "kim", func(u *identity.User) { u.DateOfBirthMs = b.born(19) }))
		got, err := familyCallsAsk(familyCallsAs(ctx, alice), b.ListManagedChildren, &identitypb.ListManagedChildrenRequest{})
		require.NoError(t, err)
		callsSame(t, &identitypb.ListManagedChildrenResponse{
			Children: []*identitypb.User{b.summary(robin, "robin", b.before())},
		}, got)
	})

	t.Run("a cursor of nobody", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice, _ := b.household(ctx, t)
		_, err := familyCallsAsk(familyCallsAs(ctx, alice), b.ListManagedChildren, &identitypb.ListManagedChildrenRequest{Cursor: "%"})
		familyCallsRefused(t, err, connect.CodeInvalidArgument, refusal.FamilyCursorInvalid)
	})
}

func TestGetGuardiansCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.GetGuardiansRequest{}, "child_user_id", "limit", "cursor")

	t.Run("two, a page each", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice, robin := b.household(ctx, t)
		bob := b.grownUp(ctx, t, "bob")
		b.guards(ctx, t, bob, robin)
		// One guardian does not learn the other's address, number or date of birth.
		want := map[string]*identitypb.User{alice: b.parent(alice, "alice"), bob: b.parent(bob, "bob")}
		all := familyCallsPages(t, func(cursor string) ([]*identitypb.User, string, error) {
			page, err := familyCallsAsk(familyCallsAs(ctx, alice), b.GetGuardians,
				&identitypb.GetGuardiansRequest{ChildUserId: robin, Limit: 1, Cursor: cursor})
			return page.GetGuardians(), page.GetNextCursor(), err
		})
		require.Len(t, all, 2)
		assert.NotEqual(t, all[0].GetId(), all[1].GetId())
		for _, guardian := range all {
			callsSame(t, want[guardian.GetId()], guardian)
		}
	})

	for name, c := range map[string]struct {
		req    *identitypb.GetGuardiansRequest
		reason refusal.Reason
	}{
		"no child named":     {&identitypb.GetGuardiansRequest{}, refusal.ChildRequestInvalid},
		"a cursor of nobody": {&identitypb.GetGuardiansRequest{ChildUserId: "robin", Cursor: "%"}, refusal.FamilyCursorInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newFamilyCallsBench(t)
			_, err := familyCallsAsk(familyCallsAs(ctx, b.grownUp(ctx, t, "alice")), b.GetGuardians, c.req)
			familyCallsRefused(t, err, connect.CodeInvalidArgument, c.reason)
		})
	}
}

func TestGetManagedChildAuthorizationCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.GetManagedChildAuthorizationRequest{}, "child_user_id", "guardian_user_id")
	b, ctx := newFamilyCallsBench(t)
	alice, robin := b.household(ctx, t)
	bob := b.grownUp(ctx, t, "bob")
	service := identity.WithCaller(ctx, identity.Caller{
		Procedure: "GetManagedChildAuthorization", Credential: "managed_child_reader", ProjectID: identity.ProjectOf(ctx).ID,
	})

	questions := []struct {
		name, child, guardian string
		want                  bool
	}{
		{"their guardian", robin, alice, true},
		{"somebody else", robin, bob, false},
		{"the ids the other way round", alice, robin, false},
		{"a child nobody knows", "nobody", alice, false},
	}
	for _, c := range questions {
		got, err := familyCallsAsk(service, b.GetManagedChildAuthorization,
			&identitypb.GetManagedChildAuthorizationRequest{ChildUserId: c.child, GuardianUserId: c.guardian})
		require.NoError(t, err, c.name)
		assert.Equal(t, c.want, got.GetAuthorized(), c.name)
	}
	lines := b.audited(ctx, t, audit.EventManagedChildAuthorization)
	assert.Len(t, lines, len(questions), "a no is written down as a yes is")
	for _, line := range lines {
		assert.Equal(t, "credential:managed_child_reader", line.Actor)
	}

	long := strings.Repeat("a", 129)
	for name, req := range map[string]*identitypb.GetManagedChildAuthorizationRequest{
		"a child's id too long":    {ChildUserId: long, GuardianUserId: alice},
		"a guardian's id too long": {ChildUserId: robin, GuardianUserId: long},
		"no child":                 {GuardianUserId: alice},
		"no guardian":              {ChildUserId: robin},
	} {
		got, err := familyCallsAsk(service, b.GetManagedChildAuthorization, req)
		familyCallsRefused(t, err, connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
		assert.Nil(t, got, name)
	}
}

// strangers adds Alice, and a child who is on and nobody's.
func (b *familyCallsBench) strangers(ctx context.Context, t *testing.T) (alice, robin string) {
	t.Helper()
	return b.grownUp(ctx, t, "alice"), b.child(ctx, t, "robin")
}

// unproved adds Alice without a phone, a passkey or an identity check, and a child who waits for consent.
func (b *familyCallsBench) unproved(ctx context.Context, t *testing.T) (alice, robin string) {
	t.Helper()
	return b.grownUp(ctx, t, "alice", func(u *identity.User) { u.PhoneNumber = "" }), b.child(ctx, t, "robin", familyCallsWaits)
}

func TestGrantParentalConsentCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.GrantParentalConsentRequest{},
		"child_user_id", "policy_version", "step_up_password", "step_up_passkey")
	familyCallsSteppedUp(t, "guardian.grant_consent", (*familyCallsBench).waiting, func(
		ctx context.Context, b *familyCallsBench, childID, password string, passkey *identitypb.PasskeyReauthentication,
	) error {
		_, err := familyCallsAsk(ctx, b.GrantParentalConsent, &identitypb.GrantParentalConsentRequest{
			ChildUserId: childID, PolicyVersion: familyCallsPolicy, StepUpPassword: password, StepUpPasskey: passkey,
		})
		return err
	})

	t.Run("a child who waits", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		b.rules.Markets = map[string]family.Thresholds{"GB": {ChildMaxAge: 12, AdultAge: 18}}
		alice, robin := b.waiting(ctx, t)
		b.credentials.passkeys[alice] = true
		got, err := familyCallsAsk(familyCallsAs(ctx, alice), b.GrantParentalConsent, &identitypb.GrantParentalConsentRequest{
			ChildUserId: robin, PolicyVersion: familyCallsPolicy, StepUpPassword: familyCallsAlices,
		})
		require.NoError(t, err)
		require.NotEmpty(t, got.GetRecord().GetId())
		want := b.consent(got.GetRecord().GetId(), robin, alice, b.now())
		want.Market = "GB"
		want.VerificationFactors = []identitypb.ParentalConsentVerificationFactor{
			identitypb.ParentalConsentVerificationFactor_PARENTAL_CONSENT_VERIFICATION_FACTOR_PASSKEY,
			identitypb.ParentalConsentVerificationFactor_PARENTAL_CONSENT_VERIFICATION_FACTOR_VERIFIED_PHONE,
		}
		callsSame(t, &identitypb.GrantParentalConsentResponse{
			Record: want, ChildStatus: identitypb.UserStatus_USER_STATUS_ACTIVE,
		}, got)
		assert.Equal(t, identity.StatusActive, b.user(ctx, t, robin).Status)
		assert.Equal(t, []string{robin}, b.children(ctx, t, alice))
	})

	for name, c := range map[string]struct {
		prepare func(b *familyCallsBench, ctx context.Context, t *testing.T) (alice, robin string)
		policy  string
		code    connect.Code
		reason  refusal.Reason
	}{
		"a child who waits for nothing": {
			(*familyCallsBench).strangers, familyCallsPolicy, connect.CodeFailedPrecondition, refusal.ConsentNotAwaited,
		},
		"no version of the policy": {(*familyCallsBench).waiting, " ", connect.CodeInvalidArgument, refusal.ChildRequestInvalid},
		"a guardian who has shown nothing": {
			(*familyCallsBench).unproved, familyCallsPolicy, connect.CodeFailedPrecondition, refusal.GuardianFactorMissing,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newFamilyCallsBench(t)
			alice, robin := c.prepare(b, ctx, t)
			got, err := familyCallsAsk(familyCallsAs(ctx, alice), b.GrantParentalConsent, &identitypb.GrantParentalConsentRequest{
				ChildUserId: robin, PolicyVersion: c.policy, StepUpPassword: familyCallsAlices,
			})
			familyCallsRefused(t, err, c.code, c.reason)
			assert.Nil(t, got)
			assert.Empty(t, b.consents(ctx, t, robin))
			assert.Empty(t, b.children(ctx, t, alice))
		})
	}
}

func TestRevokeParentalConsentCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.RevokeParentalConsentRequest{}, "child_user_id", "reason")

	for name, c := range map[string]struct {
		another bool
		status  identitypb.UserStatus
		kept    string
	}{
		"the only consent":  {false, identitypb.UserStatus_USER_STATUS_PENDING_PARENTAL_CONSENT, identity.StatusPendingParentalConsent},
		"another's as well": {true, identitypb.UserStatus_USER_STATUS_ACTIVE, identity.StatusActive},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newFamilyCallsBench(t)
			alice, robin := b.household(ctx, t)
			given := b.consents(ctx, t, robin)
			require.Len(t, given, 1)
			if c.another {
				b.guards(ctx, t, b.grownUp(ctx, t, "bob"), robin)
			}
			b.ending.open[robin] = 1

			got, err := familyCallsAsk(familyCallsAs(ctx, alice), b.RevokeParentalConsent,
				&identitypb.RevokeParentalConsentRequest{ChildUserId: robin, Reason: "we moved away"})
			require.NoError(t, err)
			want := b.consent(given[0].ID, robin, alice, b.before())
			want.RevokedAt, want.RevokedByUserId = b.now(), alice
			callsSame(t, &identitypb.RevokeParentalConsentResponse{Record: want, ChildStatus: c.status}, got)

			assert.Equal(t, c.kept, b.user(ctx, t, robin).Status)
			assert.Empty(t, b.children(ctx, t, alice))
			told := map[string]any{
				"consent_id": given[0].ID, "reason": "we moved away", "child_status": c.kept, "sessions": 0.0, "still_covered": c.another,
			}
			if c.another {
				assert.Empty(t, b.ending.ended)
			} else {
				told["sessions"] = 1.0
				assert.Equal(t, []familyCallsEnded{{robin, identity.End{Why: "account_suspended", By: alice}}}, b.ending.ended)
			}
			assert.Equal(t, []map[string]any{told}, b.told(ctx, t, audit.EventParentalConsentRevoked))
		})
	}

	t.Run("a consent of somebody else", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		_, robin := b.household(ctx, t)
		_, err := familyCallsAsk(familyCallsAs(ctx, b.grownUp(ctx, t, "bob")), b.RevokeParentalConsent,
			&identitypb.RevokeParentalConsentRequest{ChildUserId: robin})
		familyCallsRefused(t, err, connect.CodeNotFound, refusal.ConsentNotFound)
		assert.Len(t, b.consents(ctx, t, robin), 1)
		assert.Equal(t, identity.StatusActive, b.user(ctx, t, robin).Status)
	})

	t.Run("no child named", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice, _ := b.household(ctx, t)
		_, err := familyCallsAsk(familyCallsAs(ctx, alice), b.RevokeParentalConsent, &identitypb.RevokeParentalConsentRequest{})
		familyCallsRefused(t, err, connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
	})
}

func familyCallsAgeless(u *identity.User) { u.DateOfBirthMs = nil }

func TestSubmitDateOfBirthCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.SubmitDateOfBirthRequest{}, "completion_token", "date_of_birth_ms", "date_of_birth_unix_ms")

	first := int64(0) // The first day of 1970, which is a birthday like any other.
	for name, c := range map[string]struct {
		date  func(b *familyCallsBench) *int64
		older bool
	}{
		"the newer field":                       {func(b *familyCallsBench) *int64 { return b.born(40) }, false},
		"the older field":                       {func(b *familyCallsBench) *int64 { return b.born(40) }, true},
		"the first day of 1970, in the newer":   {func(*familyCallsBench) *int64 { return &first }, false},
		"a day before 1970, in the older field": {func(*familyCallsBench) *int64 { return new(int64(-86_400_000)) }, true},
	} {
		t.Run("signed in, "+name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newFamilyCallsBench(t)
			alice := b.grownUp(ctx, t, "alice", familyCallsAgeless)
			date := *c.date(b)
			req := &identitypb.SubmitDateOfBirthRequest{CompletionToken: b.ticket(ctx, t, alice), DateOfBirthUnixMs: &date}
			if c.older {
				req.DateOfBirthMs, req.DateOfBirthUnixMs = date, nil
			}

			resp, err := b.SubmitDateOfBirth(ctx, connect.NewRequest(req))
			require.NoError(t, err)
			assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"))
			callsSame(t, &identitypb.SubmitDateOfBirthResponse{
				User: b.own(alice, "alice", "+15550101", date), AccessToken: familyCallsAccess, RefreshToken: familyCallsRefresh,
				ExpiresIn: 900,
			}, resp.Msg)
			assert.Equal(t, []identity.NewSession{b.signIn(alice)}, b.sessions.opened, "it goes on with the sign-in that stopped")
			b.unsaid(ctx, t, nil, req.GetCompletionToken(), familyCallsAccess, familyCallsRefresh)
		})
	}

	t.Run("a child, who waits for consent", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		robin := b.child(ctx, t, "robin", familyCallsAgeless)
		req := &identitypb.SubmitDateOfBirthRequest{CompletionToken: b.ticket(ctx, t, robin), DateOfBirthUnixMs: b.born(8)}
		got, err := familyCallsAsk(ctx, b.SubmitDateOfBirth, req)
		require.NoError(t, err)
		want := b.whole(robin, "robin", b.before())
		want.Status, want.UpdatedAt = identitypb.UserStatus_USER_STATUS_PENDING_PARENTAL_CONSENT, b.now()
		callsSame(t, &identitypb.SubmitDateOfBirthResponse{User: want}, got)
		assert.Empty(t, b.sessions.opened)
		b.unsaid(ctx, t, nil, req.GetCompletionToken(), strconv.FormatInt(req.GetDateOfBirthUnixMs(), 10))
	})

	for name, c := range map[string]struct {
		change func(b *familyCallsBench, req *identitypb.SubmitDateOfBirthRequest)
		code   connect.Code
		reason refusal.Reason
	}{
		"two dates that differ": {
			func(b *familyCallsBench, req *identitypb.SubmitDateOfBirthRequest) { req.DateOfBirthMs = *b.born(41) },
			connect.CodeInvalidArgument, refusal.DateOfBirthInvalid,
		},
		"no date": {
			func(_ *familyCallsBench, req *identitypb.SubmitDateOfBirthRequest) { req.DateOfBirthUnixMs = nil },
			connect.CodeInvalidArgument, refusal.DateOfBirthInvalid,
		},
		"a date to come": {
			func(b *familyCallsBench, req *identitypb.SubmitDateOfBirthRequest) {
				req.DateOfBirthUnixMs = b.born(-2)
			},
			connect.CodeInvalidArgument, refusal.DateOfBirthInvalid,
		},
		"a ticket of nobody": {
			func(_ *familyCallsBench, req *identitypb.SubmitDateOfBirthRequest) { req.CompletionToken = "no-ticket" },
			connect.CodeUnauthenticated, refusal.DateOfBirthTicketInvalid,
		},
		"no ticket": {
			func(_ *familyCallsBench, req *identitypb.SubmitDateOfBirthRequest) { req.CompletionToken = "" },
			connect.CodeUnauthenticated, refusal.DateOfBirthTicketInvalid,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newFamilyCallsBench(t)
			alice := b.grownUp(ctx, t, "alice", familyCallsAgeless)
			req := &identitypb.SubmitDateOfBirthRequest{CompletionToken: b.ticket(ctx, t, alice), DateOfBirthUnixMs: b.born(40)}
			c.change(b, req)
			got, err := familyCallsAsk(ctx, b.SubmitDateOfBirth, req)
			familyCallsRefused(t, err, c.code, c.reason)
			assert.Nil(t, got)
			assert.Nil(t, b.user(ctx, t, alice).DateOfBirthMs)
			assert.Empty(t, b.sessions.opened)
			secrets := []string{req.GetCompletionToken()}
			if req.DateOfBirthUnixMs != nil {
				secrets = append(secrets, strconv.FormatInt(req.GetDateOfBirthUnixMs(), 10))
			}
			b.unsaid(ctx, t, err, secrets...)
		})
	}

	t.Run("where nothing was proved there is no ticket to go on with", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		b.rules.DateOfBirthRequired = true
		alice := b.grownUp(ctx, t, "alice", familyCallsAgeless)
		err := b.family.Enter(ctx, b.user(ctx, t, alice), identity.NewSession{UserID: alice})
		refused := familyCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.DOBRequired)
		detail, ok := refused.Detail.(*identitypb.DOBRequiredDetails)
		require.True(t, ok)
		assert.Empty(t, detail.GetCompletionToken())
	})
}

func TestBeginIdentityVerificationCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.BeginIdentityVerificationRequest{})

	t.Run("begun", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice := b.grownUp(ctx, t, "alice")
		resp, err := b.BeginIdentityVerification(familyCallsAs(ctx, alice), connect.NewRequest(&identitypb.BeginIdentityVerificationRequest{}))
		require.NoError(t, err)
		assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"))
		callsAllSet(t, resp.Msg)
		callsSame(t, &identitypb.BeginIdentityVerificationResponse{
			VerificationId: resp.Msg.GetVerificationId(), Provider: "stub", SessionToken: resp.Msg.GetSessionToken(),
			ExpiresAt: timestamppb.New(time.UnixMilli(b.clock.Load()).Add(15 * time.Minute)),
		}, resp.Msg)

		kept := b.check(ctx, t, alice, resp.Msg.GetVerificationId())
		assert.Equal(t, idv.StatusPending, kept.Status)
		assert.NotEqual(t, resp.Msg.GetSessionToken(), kept.ProviderSessionID)
		b.unsaid(ctx, t, nil, resp.Msg.GetSessionToken())
	})

	t.Run("nobody checks identities here", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		b.checkers.provider = nil
		_, err := familyCallsAsk(familyCallsAs(ctx, b.grownUp(ctx, t, "alice")), b.BeginIdentityVerification,
			&identitypb.BeginIdentityVerificationRequest{})
		familyCallsRefused(t, err, connect.CodeUnavailable, refusal.IdentityCheckUnavailable)
	})
}

// check is an identity check as it is kept.
func (b *familyCallsBench) check(ctx context.Context, t *testing.T, userID, id string) *store.IdentityVerification {
	t.Helper()
	kept, err := store.NewIdentityVerifications(b.db).OfUser(ctx, userID, id)
	require.NoError(t, err)
	require.NotNil(t, kept)
	return kept
}

// begun begins an identity check, and returns the id to ask by.
func (b *familyCallsBench) begun(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	begun, err := familyCallsAsk(familyCallsAs(ctx, userID), b.BeginIdentityVerification, &identitypb.BeginIdentityVerificationRequest{})
	require.NoError(t, err)
	return begun.GetVerificationId()
}

// decided is how an identity check is shown that was decided the moment it is asked about.
func (b *familyCallsBench) decided(
	ctx context.Context, t *testing.T, userID, id string, begunAt *timestamppb.Timestamp,
	status identitypb.IdentityVerificationStatus, why string,
) *identitypb.GetIdentityVerificationStatusResponse {
	t.Helper()
	kept := b.check(ctx, t, userID, id)
	return &identitypb.GetIdentityVerificationStatusResponse{Verification: &identitypb.IdentityVerification{
		Id: kept.ID, UserId: userID, TenantId: identity.ProjectOf(ctx).ID, Provider: "stub", ProviderSessionId: kept.ProviderSessionID,
		Status: status, CreatedAt: begunAt, UpdatedAt: b.now(), CompletedAt: b.now(), RejectionReason: why,
	}}
}

func TestGetIdentityVerificationStatusCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.GetIdentityVerificationStatusRequest{}, "verification_id")
	b, ctx := newFamilyCallsBench(t)
	alice := b.grownUp(ctx, t, "alice")
	first := b.begun(ctx, t, alice)
	begunAt := b.now()
	b.clock.Add(familyCallsMinute)
	second := b.begun(ctx, t, alice)
	b.provider.SetVerdict(b.check(ctx, t, alice, first).ProviderSessionID, idv.StatusApproved, "")
	b.provider.SetVerdict(b.check(ctx, t, alice, second).ProviderSessionID, idv.StatusRejected, "the document has expired")

	ask := func(userID, id string) (*identitypb.GetIdentityVerificationStatusResponse, error) {
		return familyCallsAsk(familyCallsAs(ctx, userID), b.GetIdentityVerificationStatus,
			&identitypb.GetIdentityVerificationStatusRequest{VerificationId: id})
	}

	byID, err := ask(alice, first)
	require.NoError(t, err)
	callsSame(t, b.decided(ctx, t, alice, first, begunAt,
		identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_APPROVED, ""), byID)
	assert.True(t, b.user(ctx, t, alice).IDVVerified)

	newest, err := ask(alice, "")
	require.NoError(t, err)
	callsSame(t, b.decided(ctx, t, alice, second, b.now(),
		identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_REJECTED, "the document has expired"), newest)

	bob := b.grownUp(ctx, t, "bob")
	for _, id := range []string{first, "idv_nobody", ""} {
		_, err := ask(bob, id)
		familyCallsRefused(t, err, connect.CodeNotFound, refusal.IdentityCheckNotFound)
	}
}
