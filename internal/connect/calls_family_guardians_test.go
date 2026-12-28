package connect

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
)

// familyCallsWeek is how long the link of an invitation works.
const familyCallsWeek = 7 * 24 * time.Hour

// asks has a guardian ask whoever has an address to look after a child too, and returns the answer and the link.
func (b *familyCallsBench) asks(ctx context.Context, t *testing.T, guardianID, childID, email string) (*identitypb.InviteGuardianResponse, string) {
	t.Helper()
	before := len(b.teller.links)
	got, err := familyCallsAsk(familyCallsAs(ctx, guardianID), b.InviteGuardian, &identitypb.InviteGuardianRequest{
		ChildUserId: childID, Email: email, StepUpPassword: familyCallsAlices,
	})
	require.NoError(t, err)
	require.Len(t, b.teller.links, before+1)
	return got, b.teller.links[before]
}

func TestInviteGuardianCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.InviteGuardianRequest{},
		"child_user_id", "email", "step_up_password", "step_up_passkey", "language")
	familyCallsGuarded(t, "guardian.invite_guardian", func(
		ctx context.Context, b *familyCallsBench, childID, password string, passkey *identitypb.PasskeyReauthentication,
	) error {
		_, err := familyCallsAsk(ctx, b.InviteGuardian, &identitypb.InviteGuardianRequest{
			ChildUserId: childID, Email: "carol@acme.example", StepUpPassword: password, StepUpPasskey: passkey,
		})
		return err
	})

	for name, tt := range map[string]struct {
		fails error
		mail  identitypb.EmailSendStatus
	}{
		"sent":                      {nil, identitypb.EmailSendStatus_EMAIL_SEND_STATUS_SENT},
		"kept, and the mail failed": {errors.New("the relay is down"), identitypb.EmailSendStatus_EMAIL_SEND_STATUS_FAILED},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newFamilyCallsBench(t)
			alice, robin := b.household(ctx, t)
			b.teller.fails = tt.fails
			got, err := familyCallsAsk(familyCallsAs(ctx, alice), b.InviteGuardian, &identitypb.InviteGuardianRequest{
				ChildUserId: robin, Email: "Bob@acme.example", StepUpPassword: familyCallsAlices, Language: "de",
			})
			require.NoError(t, err)
			require.NotEmpty(t, got.GetInvitation().GetId())
			invitation := &identitypb.GuardianInvitation{
				Id: got.GetInvitation().GetId(), ChildUserId: robin, Email: "bob@acme.example", InvitedByUserId: alice, CreatedAt: b.now(),
				ExpiresAt: timestamppb.New(b.now().AsTime().Add(familyCallsWeek)),
			}
			callsSame(t, &identitypb.InviteGuardianResponse{Invitation: invitation, EmailSendStatus: tt.mail}, got)
			b.unsaid(ctx, t, nil, append(b.teller.links, familyCallsAlices)...)

			listed, err := familyCallsAsk(familyCallsAs(ctx, alice), b.GetGuardians, &identitypb.GetGuardiansRequest{ChildUserId: robin})
			require.NoError(t, err)
			require.Len(t, listed.GetInvitations(), 1)
			callsSame(t, invitation, listed.GetInvitations()[0])
		})
	}

	t.Run("a language that is none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice, robin := b.household(ctx, t)
		_, err := familyCallsAsk(familyCallsAs(ctx, alice), b.InviteGuardian, &identitypb.InviteGuardianRequest{
			ChildUserId: robin, Email: "bob@acme.example", StepUpPassword: familyCallsAlices, Language: "no language",
		})
		familyCallsRefused(t, err, connect.CodeInvalidArgument, refusal.LanguageUnknown)
		assert.Empty(t, b.teller.links)
	})
}

// Only the first page has them, and only for a guardian: an address says who somebody is.
func TestGetGuardiansShowsWhoWasAsked(t *testing.T) {
	t.Parallel()
	b, ctx := newFamilyCallsBench(t)
	alice, robin := b.household(ctx, t)
	b.guards(ctx, t, b.grownUp(ctx, t, "bob"), robin)
	b.asks(ctx, t, alice, robin, "carol@acme.example")

	first, err := familyCallsAsk(familyCallsAs(ctx, alice), b.GetGuardians, &identitypb.GetGuardiansRequest{ChildUserId: robin, Limit: 1})
	require.NoError(t, err)
	assert.Len(t, first.GetInvitations(), 1)
	require.NotEmpty(t, first.GetNextCursor())
	second, err := familyCallsAsk(familyCallsAs(ctx, alice), b.GetGuardians,
		&identitypb.GetGuardiansRequest{ChildUserId: robin, Limit: 1, Cursor: first.GetNextCursor()})
	require.NoError(t, err)
	assert.Empty(t, second.GetInvitations())
	assert.Len(t, second.GetGuardians(), 1)

	open, err := b.openGuardianInvitations(familyCallsAs(ctx, b.grownUp(ctx, t, "dan")), robin)
	require.NoError(t, err)
	assert.Empty(t, open)
}

func TestCancelGuardianInvitationCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.CancelGuardianInvitationRequest{}, "child_user_id", "invitation_id")
	b, ctx := newFamilyCallsBench(t)
	alice, robin := b.household(ctx, t)
	bob := b.grownUp(ctx, t, "bob")
	made, link := b.asks(ctx, t, alice, robin, "bob@acme.example")
	request := &identitypb.CancelGuardianInvitationRequest{ChildUserId: robin, InvitationId: made.GetInvitation().GetId()}

	_, err := familyCallsAsk(familyCallsAs(ctx, b.grownUp(ctx, t, "carol")), b.CancelGuardianInvitation, request)
	familyCallsRefused(t, err, connect.CodePermissionDenied, refusal.NotGuardian)
	_, err = familyCallsAsk(familyCallsAs(ctx, bob), b.GetGuardianInvitation, &identitypb.GetGuardianInvitationRequest{Token: link})
	require.NoError(t, err, "nobody else took it back")

	for range 2 {
		_, err = familyCallsAsk(familyCallsAs(ctx, alice), b.CancelGuardianInvitation, request)
		require.NoError(t, err, "one that is gone answers the same")
	}
	_, err = familyCallsAsk(familyCallsAs(ctx, bob), b.GetGuardianInvitation, &identitypb.GetGuardianInvitationRequest{Token: link})
	familyCallsRefused(t, err, connect.CodeNotFound, refusal.GuardianInvitationUnknown)

	_, err = familyCallsAsk(familyCallsAs(ctx, alice), b.CancelGuardianInvitation,
		&identitypb.CancelGuardianInvitationRequest{ChildUserId: robin})
	familyCallsRefused(t, err, connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
}

func TestGetGuardianInvitationCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.GetGuardianInvitationRequest{}, "token")
	b, ctx := newFamilyCallsBench(t)
	alice, robin := b.household(ctx, t)
	bob := b.grownUp(ctx, t, "bob")
	made, link := b.asks(ctx, t, alice, robin, "bob@acme.example")

	got, err := familyCallsAsk(familyCallsAs(ctx, bob), b.GetGuardianInvitation, &identitypb.GetGuardianInvitationRequest{Token: link})
	require.NoError(t, err)
	callsSame(t, &identitypb.GetGuardianInvitationResponse{
		ChildDisplayName: "Robin", InvitedByDisplayName: "alice", ExpiresAt: made.GetInvitation().GetExpiresAt(),
	}, got)

	for name, tt := range map[string]struct{ caller, token string }{
		"whoever invited":       {alice, link},
		"somebody it is not to": {b.grownUp(ctx, t, "carol"), link},
		"a link that was never": {bob, strings.Repeat("A", len(link))},
		"no link":               {bob, ""},
	} {
		_, err := familyCallsAsk(familyCallsAs(ctx, tt.caller), b.GetGuardianInvitation, &identitypb.GetGuardianInvitationRequest{Token: tt.token})
		familyCallsRefused(t, err, connect.CodeNotFound, refusal.GuardianInvitationUnknown)
		b.unsaid(ctx, t, err, tt.token)
		assert.Error(t, err, name)
	}
}

func TestAcceptGuardianInvitationCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.AcceptGuardianInvitationRequest{},
		"token", "policy_version", "step_up_password", "step_up_passkey")

	for name, tt := range map[string]struct {
		change func(b *familyCallsBench, req *identitypb.AcceptGuardianInvitationRequest)
		code   connect.Code
		reason refusal.Reason
	}{
		"with a password": {},
		"with a passkey": {change: func(b *familyCallsBench, req *identitypb.AcceptGuardianInvitationRequest) {
			req.StepUpPassword, req.StepUpPasskey = "", b.approves("guardian.accept_invitation", "")
		}},
		"with a wrong password": {
			func(_ *familyCallsBench, req *identitypb.AcceptGuardianInvitationRequest) {
				req.StepUpPassword = "Alices-password-8"
			},
			connect.CodeUnauthenticated, refusal.GuardianStepUpFailed,
		},
		"with a passkey's answer for something else": {
			func(b *familyCallsBench, req *identitypb.AcceptGuardianInvitationRequest) {
				req.StepUpPassword, req.StepUpPasskey = "", b.approves("guardian.grant_consent", "")
			},
			connect.CodeUnauthenticated, refusal.GuardianStepUpFailed,
		},
		"without the notice that was shown": {
			func(_ *familyCallsBench, req *identitypb.AcceptGuardianInvitationRequest) { req.PolicyVersion = "" },
			connect.CodeInvalidArgument, refusal.ChildRequestInvalid,
		},
		"with a link that was never": {
			func(_ *familyCallsBench, req *identitypb.AcceptGuardianInvitationRequest) {
				req.Token = strings.Repeat("A", len(req.GetToken()))
			},
			connect.CodeNotFound, refusal.GuardianInvitationUnknown,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newFamilyCallsBench(t)
			alice, robin := b.household(ctx, t)
			bob := b.grownUp(ctx, t, "bob")
			_, link := b.asks(ctx, t, alice, robin, "bob@acme.example")
			req := &identitypb.AcceptGuardianInvitationRequest{Token: link, PolicyVersion: familyCallsPolicy, StepUpPassword: familyCallsAlices}
			if tt.change != nil {
				tt.change(b, req)
			}
			got, err := familyCallsAsk(familyCallsAs(ctx, bob), b.AcceptGuardianInvitation, req)
			b.unsaid(ctx, t, err, link, req.GetStepUpPassword(), req.GetStepUpPasskey().GetCredentialJson())
			if tt.reason != "" {
				familyCallsRefused(t, err, tt.code, tt.reason)
				assert.Empty(t, b.children(ctx, t, bob))
				assert.Len(t, b.consents(ctx, t, robin), 1)
				return
			}
			require.NoError(t, err)
			require.NotEmpty(t, got.GetRecord().GetId())
			want := b.consent(got.GetRecord().GetId(), robin, bob, b.now())
			want.Market = got.GetRecord().GetMarket()
			callsSame(t, &identitypb.AcceptGuardianInvitationResponse{
				Record: want, Child: b.summary(robin, "robin", b.before()),
			}, got)
			assert.Equal(t, []string{robin}, b.children(ctx, t, bob))
			assert.Equal(t, []string{alice}, b.teller.told, "the others are told")
		})
	}
}

func TestRemoveGuardianCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.RemoveGuardianRequest{},
		"child_user_id", "guardian_user_id", "step_up_password", "step_up_passkey")
	familyCallsGuarded(t, "guardian.remove_guardian", func(
		ctx context.Context, b *familyCallsBench, childID, password string, passkey *identitypb.PasskeyReauthentication,
	) error {
		_, err := familyCallsAsk(ctx, b.RemoveGuardian, &identitypb.RemoveGuardianRequest{
			ChildUserId: childID, GuardianUserId: "somebody", StepUpPassword: password, StepUpPasskey: passkey,
		})
		return err
	})

	t.Run("one who came after", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice, robin := b.household(ctx, t)
		bob := b.grownUp(ctx, t, "bob")
		_, link := b.asks(ctx, t, alice, robin, "bob@acme.example")
		_, err := familyCallsAsk(familyCallsAs(ctx, bob), b.AcceptGuardianInvitation,
			&identitypb.AcceptGuardianInvitationRequest{Token: link, PolicyVersion: familyCallsPolicy, StepUpPassword: familyCallsAlices})
		require.NoError(t, err)

		_, err = familyCallsAsk(familyCallsAs(ctx, bob), b.RemoveGuardian,
			&identitypb.RemoveGuardianRequest{ChildUserId: robin, GuardianUserId: alice, StepUpPassword: familyCallsAlices})
		familyCallsRefused(t, err, connect.CodePermissionDenied, refusal.GuardianCameBefore)
		assert.Equal(t, []string{robin}, b.children(ctx, t, alice))

		_, err = familyCallsAsk(familyCallsAs(ctx, alice), b.RemoveGuardian,
			&identitypb.RemoveGuardianRequest{ChildUserId: robin, GuardianUserId: bob, StepUpPassword: familyCallsAlices})
		require.NoError(t, err)
		assert.Empty(t, b.children(ctx, t, bob))
		require.Len(t, b.consents(ctx, t, robin), 1)
		assert.Equal(t, alice, b.consents(ctx, t, robin)[0].ConsentingUserID)
	})

	t.Run("the last one stays", func(t *testing.T) {
		t.Parallel()
		b, ctx := newFamilyCallsBench(t)
		alice, robin := b.household(ctx, t)
		_, err := familyCallsAsk(familyCallsAs(ctx, alice), b.RemoveGuardian,
			&identitypb.RemoveGuardianRequest{ChildUserId: robin, GuardianUserId: alice, StepUpPassword: familyCallsAlices})
		familyCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.GuardianLast)
		assert.Equal(t, []string{robin}, b.children(ctx, t, alice))
	})
}

func TestResetManagedChildPasskeysCall(t *testing.T) {
	t.Parallel()
	familyCallsKnown(t, &identitypb.ResetManagedChildPasskeysRequest{}, "child_user_id", "step_up_password", "step_up_passkey")
	familyCallsGuarded(t, "guardian.reset_child_passkeys", func(
		ctx context.Context, b *familyCallsBench, childID, password string, passkey *identitypb.PasskeyReauthentication,
	) error {
		_, err := familyCallsAsk(ctx, b.ResetManagedChildPasskeys, &identitypb.ResetManagedChildPasskeysRequest{
			ChildUserId: childID, StepUpPassword: password, StepUpPasskey: passkey,
		})
		return err
	})

	b, ctx := newFamilyCallsBench(t)
	alice, robin := b.household(ctx, t)
	b.credentials.passkeys[robin], b.ending.open[robin] = true, 1
	resp, err := b.ResetManagedChildPasskeys(familyCallsAs(ctx, alice), connect.NewRequest(&identitypb.ResetManagedChildPasskeysRequest{
		ChildUserId: robin, StepUpPassword: familyCallsAlices,
	}))
	require.NoError(t, err)
	assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"))
	assert.Equal(t, int32(1), resp.Msg.GetPasskeysRemoved())
	assert.Equal(t, []familyCallsEnded{{robin, identity.End{Why: "signed_out_everywhere", By: alice}}}, b.ending.ended)
	assert.Equal(t, []map[string]any{{"passkeys": 1.0, "sessions": 1.0}}, b.told(ctx, t, audit.EventGuardianChildPasskeysReset))
	b.unsaid(ctx, t, nil, resp.Msg.GetEnrolmentToken())

	holder, carried, ok, err := b.family.Tickets.Read(ctx, "passkey_enrolment", resp.Msg.GetEnrolmentToken())
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, robin, holder)
	still, err := b.family.Enrols(ctx, robin, carried)
	require.NoError(t, err)
	assert.True(t, still, "the ticket puts a passkey on the account")
}
