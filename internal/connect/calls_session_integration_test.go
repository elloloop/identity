package connect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt"
)

// sessionCallsFields are the fields that an app of the last release reads from an answer, by their numbers.
type sessionCallsFields map[protoreflect.FieldNumber]protoreflect.Name

var sessionCallsRenewedFields = sessionCallsFields{1: "user", 2: "access_token", 3: "refresh_token"}

// sessionCallsReads checks that an answer has each of these fields, set, where the app looks for it.
func sessionCallsReads(t *testing.T, answer proto.Message, fields sessionCallsFields) {
	t.Helper()
	m := answer.ProtoReflect()
	for number, name := range fields {
		field := m.Descriptor().Fields().ByNumber(number)
		require.NotNil(t, field, name)
		require.Equal(t, name, field.Name())
		assert.True(t, m.Has(field), name)
	}
}

// TestAnOlderAppRenews is the promise to an app of the last release: whichever door is closed, it is told why in a word
// it knows and that its token is kept, and it goes on with that token. An app of today is told the rest.
func TestAnOlderAppRenews(t *testing.T) {
	t.Parallel()
	older := func(reason identitypb.TenantSelectionRefusal, codes ...string) *identitypb.TenantSelectionRefusedDetails {
		return &identitypb.TenantSelectionRefusedDetails{Reason: reason, PhoneCallingCodes: codes}
	}
	newer := func(reason identitypb.TenantSelectionRefusal, options ...*identitypb.WayOption) *identitypb.TenantSelectionRefusedDetails {
		detail := &identitypb.TenantSelectionRefusedDetails{Reason: reason}
		if len(options) > 0 {
			detail.Steps = []*identitypb.ProofStep{{AnyOf: options}}
		}
		return detail
	}
	const (
		notAMember  = identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER
		loginPolicy = identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_LOGIN_POLICY
		needsPhone  = identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_PHONE_VERIFICATION_REQUIRED
		moreProof   = identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED
		addressGone = identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_ADDRESS_GONE
		ended       = identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_ENDED
		network     = identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NETWORK
	)
	type closes func(ctx context.Context, t *testing.T, b *sessionCallsBench, acme, userID string)
	ruled := func(members string) closes {
		return func(ctx context.Context, t *testing.T, b *sessionCallsBench, acme, _ string) {
			t.Helper()
			b.rule(ctx, t, acme, members)
		}
	}
	paused := func(why string) closes {
		return func(ctx context.Context, t *testing.T, b *sessionCallsBench, acme, userID string) {
			t.Helper()
			b.pause(ctx, t, acme, userID, why)
		}
	}
	for name, c := range map[string]struct {
		closes       closes
		reason       refusal.Reason
		older, newer *identitypb.TenantSelectionRefusedDetails
	}{
		"no place there": {
			func(ctx context.Context, t *testing.T, b *sessionCallsBench, acme, userID string) {
				t.Helper()
				b.exec(ctx, t, `DELETE FROM tenant_memberships WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
					identity.ProjectOf(ctx).ID, acme, userID)
			},
			refusal.TenantNotMember, older(notAMember), newer(notAMember),
		},
		"switched off there": {
			func(ctx context.Context, t *testing.T, b *sessionCallsBench, acme, userID string) {
				t.Helper()
				b.exec(ctx, t, `UPDATE tenant_memberships SET status = 'suspended'
					WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`, identity.ProjectOf(ctx).ID, acme, userID)
			},
			refusal.TenantNotMember, older(notAMember), newer(notAMember),
		},
		"the company is suspended": {
			func(ctx context.Context, t *testing.T, b *sessionCallsBench, acme, _ string) {
				t.Helper()
				b.exec(ctx, t, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, acme)
			},
			refusal.TenantNotMember, older(notAMember), newer(notAMember),
		},
		"the address was taken back":  {paused("address_taken_back"), refusal.EntryAddressGone, older(notAMember), newer(addressGone)},
		"the address is switched off": {paused("address_suspended"), refusal.EntryAddressGone, older(notAMember), newer(addressGone)},
		"the address is not let out":  {paused("address_not_taken"), refusal.EntryAddressGone, older(notAMember), newer(addressGone)},
		"the place was ended":         {paused("ended"), refusal.EntryEnded, older(notAMember), newer(ended)},
		"the place has come to its end": {
			func(ctx context.Context, t *testing.T, b *sessionCallsBench, acme, userID string) {
				t.Helper()
				b.exec(ctx, t, `UPDATE tenant_memberships SET ends_at_ms = $4
					WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
					identity.ProjectOf(ctx).ID, acme, userID, b.clock.Load())
			},
			refusal.EntryEnded, older(notAMember), newer(ended),
		},
		"another network": {
			ruled(`{"networks": ["203.0.113.0/24"]}`), refusal.EntryNetwork, older(loginPolicy), newer(network),
		},
		"a second step": {
			ruled(sessionCallsTwoSteps), refusal.EntryMoreProof, older(loginPolicy),
			newer(moreProof, &identitypb.WayOption{Way: identitypb.Way_WAY_PASSKEY, Add: true}),
		},
		"a phone": {
			ruled(`{"verified_phone": true, "phone_calling_codes": ["44", "353"]}`), refusal.EntryMoreProof,
			older(needsPhone, "44", "353"),
			newer(moreProof, &identitypb.WayOption{
				Way: identitypb.Way_WAY_PHONE_CODE, PhoneCallingCodes: []string{"44", "353"}, Add: true,
			}),
		},
		"a way they do not have": {
			ruled(`{"ways": ["passkey"]}`), refusal.EntryMoreProof, older(loginPolicy),
			newer(moreProof, &identitypb.WayOption{Way: identitypb.Way_WAY_PASSKEY, Add: true}),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newSessionCalls(t)
			acme, alice := b.alice(ctx, t)
			in := b.signIn(ctx, t, alice.id, alice.own)
			c.closes(ctx, t, b, acme, alice.id)

			req := &identitypb.RefreshTokenRequest{RefreshToken: in.RefreshToken, TenantId: acme}
			_, err := b.RefreshToken(ctx, connect.NewRequest(req))
			callsSame(t, c.older, sessionCallsKept(t, err, c.reason))
			kept := b.renews(ctx, t, in.RefreshToken, "")
			sessionCallsReads(t, kept, sessionCallsRenewedFields)

			req.RefreshToken, req.NewerReasons = kept.GetRefreshToken(), true
			_, err = b.RefreshToken(ctx, connect.NewRequest(req))
			callsSame(t, c.newer, sessionCallsKept(t, err, c.reason))
			b.renews(ctx, t, kept.GetRefreshToken(), "")
		})
	}
}

// olderToken is a refresh token as the last release wrote it an hour ago, for a session with this sid, or for none. kept
// is whether that release kept a row of the session, which has then the one proof every such session was given.
func (b *sessionCallsBench) olderToken(ctx context.Context, t *testing.T, userID, sid string, kept bool) string {
	t.Helper()
	project, beganAtMs := identity.ProjectOf(ctx).ID, b.clock.Load()-60*sessionCallsMinute
	token := "older-" + identity.NewID()
	digest := sha256.Sum256([]byte(token))
	require.NoError(t, store.NewRefreshTokens(b.db).Insert(ctx, store.RefreshTokenRow{
		ID: identity.NewID(), ProjectID: project, TokenHash: hex.EncodeToString(digest[:]), UserID: userID, SID: sid,
		DeviceName: "Safari on iPhone", IPAddress: sessionCallsNetwork, UserAgent: sessionCallsUserAgent,
		CreatedAtMs: beganAtMs, LastUsedAtMs: beganAtMs, SessionStartedAtMs: beganAtMs,
		ExpiresAtMs: b.clock.Load() + 60*sessionCallsMinute,
	}))
	if kept {
		require.NoError(t, store.NewSessions(b.db).Insert(ctx, store.SessionRow{
			ID: identity.NewID(), ProjectID: project, SID: sid, UserID: userID, CreatedAtMs: beganAtMs,
		}))
		require.NoError(t, store.NewSessionProofs(b.db).Insert(ctx, []identity.SessionProof{{
			ProjectID: project, SID: sid, AttemptID: sid, Way: identity.WayEarlier, ProvedAtMs: beganAtMs,
		}}))
	}
	return token
}

// olderAccessToken is an access token as the last release signed it: it does not say what it opens.
func (b *sessionCallsBench) olderAccessToken(ctx context.Context, t *testing.T, userID, sid string) string {
	t.Helper()
	token, err := b.keys.SignAccessToken(ctx, jwt.Claims{
		Sub: userID, Email: "dana@example.com", EmailVerified: true, Name: "Dana", Role: "user", Tenant: "default",
		Project: identity.ProjectOf(ctx).ID, Kind: identity.UserKindHuman, SID: sid,
		Issuer: b.set.Issuer, Audience: []string{b.set.Audience},
	}, time.Hour)
	require.NoError(t, err)
	return token
}

// TestAnAppOfTheLastReleaseKeepsWorking is an app that signed in before proofs were kept, and that nobody updated.
func TestAnAppOfTheLastReleaseKeepsWorking(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		sid  string
		kept bool
	}{
		"its session was kept":         {identity.NewID(), true},
		"its session was only named":   {identity.NewID(), false},
		"its session was not kept yet": {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newSessionCalls(t)
			acme := b.company(ctx, t, "Acme", "acme.example")
			dana, address := b.account(ctx, t, "dana@example.com")
			b.place(ctx, t, acme, dana, address, identity.RoleMember)
			token, access := b.olderToken(ctx, t, dana, c.sid, c.kept), b.olderAccessToken(ctx, t, dana, c.sid)

			// Another service goes on taking the access token it has. Here it counts as run out, so the app renews.
			here := middleware.Tokens{Keys: b.keys, Audience: b.set.Audience, RequireAudience: true}
			project := identity.ProjectOf(ctx).ID
			assert.Equal(t, dana, b.claims(t, access).Sub)
			assert.Equal(t, middleware.Verified{Refused: refusal.TokenExpired}, here.Verify(ctx, access, project, "/identity.v1.IdentityService/ListMySessions"))

			renewed := b.renews(ctx, t, token, "")
			sessionCallsReads(t, renewed, sessionCallsRenewedFields)
			assert.Equal(t, "dana@example.com", renewed.GetUser().GetEmail())
			verified := here.Verify(ctx, renewed.GetAccessToken(), project, "/identity.v1.IdentityService/ListMySessions")
			require.NoError(t, verified.Err)
			require.Empty(t, verified.Refused)
			assert.Equal(t, jwt.OpensAccount, verified.Claims.Opens)
			require.NotEmpty(t, verified.Claims.SID)
			if c.sid != "" {
				assert.Equal(t, c.sid, verified.Claims.SID, "it is the same session")
			}

			// It opens what it opened, and is worth no proof of a moment ago.
			entered := b.claims(t, b.renews(ctx, t, renewed.GetRefreshToken(), acme).GetAccessToken())
			assert.Equal(t, acme, entered.Tenant)
			missing, err := b.sessions.Own(ctx, entered.SID, false)
			require.NoError(t, err)
			assert.Empty(t, missing)
			missing, err = b.sessions.Own(ctx, entered.SID, true)
			require.NoError(t, err)
			assert.NotEmpty(t, missing)
			_, err = b.SignOutEverywhere(
				sessionCallsAs(ctx, identity.SignedIn{UserID: dana, SID: entered.SID, Opens: identity.OpensAccount}),
				connect.NewRequest(&identitypb.SignOutEverywhereRequest{}))
			sessionCallsRefused(t, err, refusal.SessionEndsNeedProof)
			assert.Equal(t, 1, b.live(ctx, t, dana))
		})
	}

	t.Run("a company must have opened its session", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSessionCalls(t)
		acme := b.company(ctx, t, "Acme", "acme.example")
		erin, work := b.account(ctx, t, "erin@acme.example")
		b.place(ctx, t, acme, erin, work, identity.RoleMember)
		renewed := b.renews(ctx, t, b.olderToken(ctx, t, erin, identity.NewID(), true), acme)
		sessionCallsReads(t, renewed, sessionCallsRenewedFields)
		assert.Equal(t, acme, b.claims(t, renewed.GetAccessToken()).Tenant)
		assert.Equal(t, identitypb.SessionOpens_SESSION_OPENS_TENANTS, renewed.GetOpens(), "the account has no way of its own")

		b.rule(ctx, t, acme, `{"ways": ["email_code"]}`)
		_, err := b.RefreshToken(ctx, connect.NewRequest(&identitypb.RefreshTokenRequest{
			RefreshToken: renewed.GetRefreshToken(), TenantId: acme, NewerReasons: true,
		}))
		// The place is theirs beyond doubt, so it says what the company asks. The address is typed: a session from before
		// proofs were kept does not say which one it was opened with, so it is told of none.
		callsSame(t, &identitypb.TenantSelectionRefusedDetails{
			Reason: identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED,
			Steps: []*identitypb.ProofStep{{AnyOf: []*identitypb.WayOption{{
				Way: identitypb.Way_WAY_EMAIL_CODE,
			}}}},
		}, sessionCallsKept(t, err, refusal.EntryMoreProof))
	})

	// Nobody knows which of its addresses opened the session, so nobody can say what it opens. It is over, which every app
	// answers with its sign-in.
	t.Run("an account with an address of its own and one of a company", func(t *testing.T) {
		t.Parallel()
		for _, into := range []bool{false, true} {
			b, ctx := newSessionCalls(t)
			acme, alice := b.alice(ctx, t)
			tenantID := ""
			if into {
				tenantID = acme
			}
			token := b.olderToken(ctx, t, alice.id, identity.NewID(), true)
			for range 2 {
				_, err := b.RefreshToken(ctx, connect.NewRequest(&identitypb.RefreshTokenRequest{RefreshToken: token, TenantId: tenantID}))
				refused := sessionCallsRefused(t, err, refusal.SessionOver)
				assert.Equal(t, connect.CodeUnauthenticated, refused.Code, "and not that they have no place")
			}
			assert.Zero(t, b.live(ctx, t, alice.id))
		}
	})

	t.Run("each answer has what it reads", testSessionCallsOlderAnswers)
}

// testSessionCallsOlderAnswers makes the calls as the last release sends them, all but the one that it does not have.
func testSessionCallsOlderAnswers(t *testing.T) {
	t.Parallel()
	b, ctx := newSessionCalls(t)
	_, alice := b.alice(ctx, t)
	b.people.passwords[alice.id] = "correct horse"
	in := b.signIn(ctx, t, alice.id, alice.own)
	as := sessionCallsAs(ctx, in)
	sessionCallsReads(t, b.renews(ctx, t, in.RefreshToken, ""), sessionCallsRenewedFields)

	sessions, err := b.ListMySessions(as, connect.NewRequest(&identitypb.ListMySessionsRequest{}))
	require.NoError(t, err)
	require.Len(t, sessions.Msg.GetSessions(), 1)
	sessionCallsReads(t, sessions.Msg, sessionCallsFields{1: "sessions"})
	sessionCallsReads(t, sessions.Msg.GetSessions()[0], sessionCallsFields{
		1: "session_id", 2: "device_name", 3: "ip_address", 4: "user_agent", 5: "created_at", 6: "last_used_at", 7: "expires_at",
		8: "current",
	})
	tenants, err := b.ListMyTenants(as, connect.NewRequest(&identitypb.ListMyTenantsRequest{}))
	require.NoError(t, err)
	require.Len(t, tenants.Msg.GetTenants(), 1)
	sessionCallsReads(t, tenants.Msg, sessionCallsFields{1: "tenants"})
	sessionCallsReads(t, tenants.Msg.GetTenants()[0], sessionCallsFields{1: "tenant_id", 2: "name", 3: "role"})

	asked, err := b.InitiateQrLogin(ctx, connect.NewRequest(&identitypb.InitiateQrLoginRequest{DeviceInfo: "Tablet", UserAgent: "tablet/1"}))
	require.NoError(t, err)
	sessionCallsReads(t, asked.Msg, sessionCallsFields{1: "session_id", 2: "qr_url", 3: "expires_in", 4: "poll_secret"})
	sessionCallsReads(t, b.statusOf(as, t, asked.Msg.GetSessionId()), sessionCallsFields{
		1: "status", 2: "new_device_info", 3: "new_device_ip", 4: "expires_at",
	})
	// Whoever approves types the number, in every app: without it no device is let in.
	approved, err := b.ApproveQrLogin(as, connect.NewRequest(&identitypb.ApproveQrLoginRequest{
		SessionId: asked.Msg.GetSessionId(), Approve: true, Number: asked.Msg.GetNumber(),
	}))
	require.NoError(t, err)
	sessionCallsReads(t, approved.Msg, sessionCallsFields{1: "status"})
	polled, err := b.PollQrLogin(ctx, connect.NewRequest(&identitypb.PollQrLoginRequest{
		SessionId: asked.Msg.GetSessionId(), PollSecret: asked.Msg.GetPollSecret(),
	}))
	require.NoError(t, err)
	sessionCallsReads(t, polled.Msg, sessionCallsFields{
		1: "status", 2: "user", 3: "access_token", 4: "refresh_token", 5: "expires_in",
	})

	_, err = b.RevokeSession(as, connect.NewRequest(&identitypb.RevokeSessionRequest{
		SessionId: b.claims(t, polled.Msg.GetAccessToken()).SID,
	}))
	require.NoError(t, err)
	everywhere, err := b.SignOutEverywhere(as, connect.NewRequest(&identitypb.SignOutEverywhereRequest{Password: "correct horse"}))
	require.NoError(t, err)
	sessionCallsReads(t, everywhere.Msg, sessionCallsFields{1: "revoked_count"})
	again := b.signIn(ctx, t, alice.id, alice.own)
	all, err := b.RevokeAllSessions(sessionCallsAs(ctx, again), connect.NewRequest(&identitypb.RevokeAllSessionsRequest{Password: "correct horse"}))
	require.NoError(t, err)
	sessionCallsReads(t, all.Msg, sessionCallsFields{1: "revoked_count"})
	_, err = b.Logout(ctx, connect.NewRequest(&identitypb.LogoutRequest{RefreshToken: again.RefreshToken}))
	require.NoError(t, err)
}
