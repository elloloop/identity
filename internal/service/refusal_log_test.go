package service

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
)

// refusalLines swaps the logger of the service under test for one that
// records, and returns what it records.
func refusalLines(logger **zap.Logger) *observer.ObservedLogs {
	core, logs := observer.New(zapcore.InfoLevel)
	*logger = zap.New(core)
	return logs
}

// onlyRPCRefusal returns the one rpc_refused line logs holds, with its fields.
func onlyRPCRefusal(t *testing.T, logs *observer.ObservedLogs) map[string]any {
	t.Helper()
	entries := logs.FilterMessage(refusal.MsgRPC).All()
	require.Len(t, entries, 1, "refusal lines: %v", logs.All())
	assert.Equal(t, zap.WarnLevel, entries[0].Level)
	return entries[0].ContextMap()
}

func requireNoneCarries(t *testing.T, fields map[string]any, secrets ...string) {
	t.Helper()
	for key, v := range fields {
		for _, secret := range secrets {
			assert.NotContains(t, fmt.Sprint(v), secret, "field %s must not carry a secret", key)
		}
	}
}

// A refresh that is refused logs one rpc_refused line with the reason, the
// project and, when the refresh token named a session, its account and
// session, never the token.
func TestRefreshToken_RefusalsAreLoggedWithTheirReason(t *testing.T) {
	t.Run("no token", func(t *testing.T) {
		f := newSelectionFixture(t)
		logs := refusalLines(&f.svc.logger)
		_, _, _, err := f.svc.RefreshToken(context.Background(), "", "", "", "")
		require.ErrorIs(t, err, ErrUnauthenticated)
		fields := onlyRPCRefusal(t, logs)
		assert.Equal(t, string(refusal.RefreshTokenMissing), fields["reason"])
		assert.Equal(t, f.project(), fields["project_id"])
		assert.Equal(t, "refresh", fields["gate"])
	})

	t.Run("unknown token", func(t *testing.T) {
		f := newSelectionFixture(t)
		logs := refusalLines(&f.svc.logger)
		const unknown = "rt-secret-unknown-token-value"
		_, _, _, err := f.svc.RefreshToken(context.Background(), unknown, "", "", "")
		require.ErrorIs(t, err, ErrUnauthenticated)
		fields := onlyRPCRefusal(t, logs)
		assert.Equal(t, string(refusal.RefreshTokenInvalid), fields["reason"])
		requireNoneCarries(t, fields, unknown, hashRefreshToken(unknown))
	})

	t.Run("replayed token", func(t *testing.T) {
		f := newSelectionFixture(t)
		old := f.refresh
		_, _, rotated, err := f.svc.RefreshToken(context.Background(), old, "", "", "")
		require.NoError(t, err)
		logs := refusalLines(&f.svc.logger)

		_, _, _, err = f.svc.RefreshToken(context.Background(), old, "", "", "")

		require.ErrorIs(t, err, ErrUnauthenticated)
		fields := onlyRPCRefusal(t, logs)
		assert.Equal(t, string(refusal.RefreshTokenReplay), fields["reason"])
		assert.Equal(t, f.user.ID, fields["user_id"])
		requireNoneCarries(t, fields, old, rotated, hashRefreshToken(old))
	})

	t.Run("expired token", func(t *testing.T) {
		f := newSelectionFixture(t)
		record, err := f.repo.FindRefreshTokenByHashIncludingConsumed(context.Background(), hashRefreshToken(f.refresh))
		require.NoError(t, err)
		f.svc.nowFunc = func() time.Time { return time.UnixMilli(record.ExpiresAt + 1000) }
		logs := refusalLines(&f.svc.logger)

		_, _, _, err = f.svc.RefreshToken(context.Background(), f.refresh, "", "", "")

		require.ErrorIs(t, err, ErrTokenExpired)
		fields := onlyRPCRefusal(t, logs)
		assert.Equal(t, string(refusal.RefreshTokenExpired), fields["reason"])
		assert.Equal(t, f.user.ID, fields["user_id"])
		requireNoneCarries(t, fields, f.refresh)
	})

	t.Run("account no longer active", func(t *testing.T) {
		f := newSelectionFixture(t)
		require.NoError(t, f.repo.UpdateUser(context.Background(), f.user.ID, map[string]any{"status": StatusDeactivated}))
		logs := refusalLines(&f.svc.logger)

		_, _, _, err := f.svc.RefreshToken(context.Background(), f.refresh, "", "", "")

		require.ErrorIs(t, err, ErrAccountNotActive)
		fields := onlyRPCRefusal(t, logs)
		assert.Equal(t, string(refusal.AccountNotActive), fields["reason"])
		assert.Equal(t, f.user.ID, fields["user_id"])
	})

	t.Run("a refresh that succeeds logs no refusal", func(t *testing.T) {
		f := newSelectionFixture(t)
		logs := refusalLines(&f.svc.logger)
		_, _, _, err := f.svc.RefreshToken(context.Background(), f.refresh, "", "", "")
		require.NoError(t, err)
		assert.Empty(t, logs.FilterMessage(refusal.MsgRPC).All())
	})
}

// Each way a tenant selection is refused logs its own reason with the tenant
// that was named, once.
func TestRefreshToken_TenantSelectionRefusalsAreLogged(t *testing.T) {
	for name, c := range map[string]struct {
		setup  func(t *testing.T, f *selectionFixture)
		reason refusal.Reason
	}{
		"not a member": {func(*testing.T, *selectionFixture) {}, refusal.TenantNotMember},
		"suspended tenant": {func(t *testing.T, f *selectionFixture) {
			t.Helper()
			f.seedTenant(t, "t-acme", TenantStatusSuspended, MembershipStatusActive)
		}, refusal.TenantNotMember},
		"selection switched off": {func(_ *testing.T, f *selectionFixture) {
			f.svc.tenantSelection = nil
		}, refusal.TenantSelectionNotEnabled},
		"membership unreadable": {func(_ *testing.T, f *selectionFixture) {
			f.members.getErr = errors.New("store down")
		}, refusal.TenantSelectionUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSelectionFixture(t)
			c.setup(t, f)
			logs := refusalLines(&f.svc.logger)

			_, _, _, err := f.svc.RefreshToken(context.Background(), f.refresh, "t-acme", "", "")

			var refused *TenantSelectionRefusedError
			require.ErrorAs(t, err, &refused)
			entries := logs.FilterMessage(refusal.MsgRPC).All()
			require.Len(t, entries, 1, "refusal lines: %v", logs.All())
			fields := entries[0].ContextMap()
			assert.Equal(t, string(c.reason), fields["reason"])
			assert.Equal(t, "t-acme", fields["tenant_id"])
			assert.Equal(t, f.user.ID, fields["user_id"])
			requireNoneCarries(t, fields, f.refresh, "store down")
		})
	}
}

// The refusals the tenant's own policy makes are logged as the selection's.
func TestTenantSelectionRefusalReason_NamesEveryRefusal(t *testing.T) {
	for refused, want := range map[TenantSelectionRefusal]refusal.Reason{
		TenantSelectionNotEnabled:    refusal.TenantSelectionNotEnabled,
		TenantSelectionNotAMember:    refusal.TenantNotMember,
		TenantSelectionUnavailable:   refusal.TenantSelectionUnavailable,
		TenantSelectionLoginPolicy:   refusal.TenantLoginPolicy,
		TenantSelectionPhoneRequired: refusal.TenantPhoneRequired,
	} {
		assert.Equal(t, want, tenantSelectionRefusalReason(refused), "refusal %d", refused)
	}
}

// A gate on a session names its refusal by the sentinel it returns, however
// that is wrapped; a gate that could not read what it judges, and any other
// error, is no refusal.
func TestSessionGateRefusalReason(t *testing.T) {
	for name, c := range map[string]struct {
		err    error
		reason refusal.Reason
		ok     bool
	}{
		"session timeout":       {ErrSessionExpired, refusal.SessionTimeout, true},
		"unverified address":    {fmt.Errorf("gate: %w", ErrEmailVerificationRequired), refusal.EmailNotVerified, true},
		"date of birth":         {&DOBRequiredError{}, refusal.DOBRequired, true},
		"identity check":        {ErrIDVRequired, refusal.IdentityVerificationRequired, true},
		"product age":           {ErrProductAgeRestricted, refusal.ProductAgeRestricted, true},
		"anonymous off":         {ErrAnonymousRefreshDisabled, refusal.AnonymousDisabled, true},
		"project access":        {ErrAccessNotAllowed, refusal.ProjectAccessDenied, true},
		"locked":                {fmt.Errorf("%w: too many attempts", ErrAccountLocked), refusal.AccountLocked, true},
		"not active":            {ErrAccountNotActive, refusal.AccountNotActive, true},
		"standing not readable": {errManagedStandingUnread, "", false},
		"store failure":         {errors.New("connection reset"), "", false},
		"no error":              {nil, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			reason, ok := sessionGateRefusalReason(c.err)
			assert.Equal(t, c.ok, ok)
			assert.Equal(t, c.reason, reason)
		})
	}
}

// A sign-in through a provider that is refused logs the provider and the
// account, with the reason the audit trail records for it.
func TestRefuseProviderSignIn_LogsTheAuditReason(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())
	writer := newRecordingAuditWriter()
	svc.audit = audit.NewLogger(writer, "proj-1", zap.NewNop())
	logs := refusalLines(&svc.logger)

	err := svc.refuseProviderSignIn(withProject("proj-1"), "user-1", "google", refusal.ProviderAddressDoesNotProveAccount)

	require.ErrorIs(t, err, ErrUnauthenticated)
	fields := onlyRPCRefusal(t, logs)
	assert.Equal(t, "provider_address_does_not_prove_account", fields["reason"])
	assert.Equal(t, "google", fields["provider"])
	assert.Equal(t, "user-1", fields["user_id"])
	assert.Equal(t, "proj-1", fields["project_id"])
	assert.Equal(t, 1, writer.countByEventTypeAndDetail(string(audit.EventLoginFailure), "reason", fields["reason"].(string)),
		"the log and the audit trail give the same reason")
}

// The hosted flow's refusals before any account is known are logged with the
// project, and a one-time code is never part of the line.
func TestHostedOAuth_RefusalsAreLogged(t *testing.T) {
	t.Run("state that is not ours", func(t *testing.T) {
		svc := newTestAuthService(t, newFakeRepo())
		logs := refusalLines(&svc.logger)
		_, err := svc.CompleteHostedOAuth(withProject("proj-1"), "google", "code", "not-a-state-token", "", "", "", []string{"csrf"})
		require.ErrorIs(t, err, ErrUnauthenticated)
		fields := onlyRPCRefusal(t, logs)
		assert.Equal(t, string(refusal.OAuthStateInvalid), fields["reason"])
		assert.Equal(t, "proj-1", fields["project_id"])
	})
	t.Run("csrf that does not match", func(t *testing.T) {
		svc := newTestAuthService(t, newFakeRepo())
		ctx := withProject("proj-1")
		begin, err := svc.BeginHostedOAuth(ctx, "google", "https://identity.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "")
		require.NoError(t, err)
		logs := refusalLines(&svc.logger)
		_, err = svc.CompleteHostedOAuth(ctx, "google", "code", stateTokenFromAuthURL(t, begin.AuthorizationURL), "", "", "", []string{"another"})
		require.ErrorIs(t, err, ErrUnauthenticated)
		assert.Equal(t, string(refusal.OAuthCSRFMismatch), onlyRPCRefusal(t, logs)["reason"])
	})
	t.Run("state minted for another project", func(t *testing.T) {
		svc := newTestAuthService(t, newFakeRepo())
		begin, err := svc.BeginHostedOAuth(withProject("proj-1"), "google", "https://identity.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "")
		require.NoError(t, err)
		logs := refusalLines(&svc.logger)
		_, err = svc.CompleteHostedOAuth(withProject("proj-2"), "google", "code", stateTokenFromAuthURL(t, begin.AuthorizationURL), "", "", "", []string{"csrf-123"})
		require.ErrorIs(t, err, ErrUnauthenticated)
		fields := onlyRPCRefusal(t, logs)
		assert.Equal(t, string(refusal.OAuthProjectMismatch), fields["reason"])
		assert.Equal(t, "proj-2", fields["project_id"])
		assert.Equal(t, "proj-1", fields["token_project_id"])
	})
	t.Run("one-time code that redeems nothing", func(t *testing.T) {
		svc := newTestAuthService(t, newFakeRepo())
		logs := refusalLines(&svc.logger)
		const code = "otc-secret-value"
		_, err := svc.RedeemOAuthCode(withProject("proj-1"), code, "", "", "")
		require.ErrorIs(t, err, ErrOAuthCodeInvalid)
		fields := onlyRPCRefusal(t, logs)
		assert.Equal(t, string(refusal.OAuthCodeInvalid), fields["reason"])
		requireNoneCarries(t, fields, code, sha256Hex(code))
	})
}

// A non-human identity's refused assertion is logged with the reason the
// audit trail records, the identity, and nothing the assertion carried.
func TestRefuseAssertion_LogsTheReason(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())
	logs := refusalLines(&svc.logger)

	err := svc.refuseAssertion(withProject("proj-1"), audit.EventNonHumanIdentitySignInRefused, "id-1", refusal.NetworkNotAllowed, "203.0.113.9", "agent/1.0")

	require.ErrorIs(t, err, ErrNonHumanIdentityAssertionRefused)
	fields := onlyRPCRefusal(t, logs)
	assert.Equal(t, "network_not_allowed", fields["reason"])
	assert.Equal(t, "id-1", fields["user_id"])
	assert.Equal(t, "proj-1", fields["project_id"])
	requireNoneCarries(t, fields, "203.0.113.9", "agent/1.0")
}

// A sign-in method used on a non-human identity is logged as such.
func TestRefuseNonHumanIdentitySignIn_IsLogged(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())
	logs := refusalLines(&svc.logger)

	err := svc.refuseNonHumanIdentitySignIn(withProject("proj-1"), &User{ID: "id-1", Kind: UserKindNonHuman}, "", "")

	require.ErrorIs(t, err, ErrNonHumanIdentitySignIn)
	fields := onlyRPCRefusal(t, logs)
	assert.Equal(t, string(refusal.NonHumanIdentitySignIn), fields["reason"])
	assert.Equal(t, "id-1", fields["user_id"])

	logs = refusalLines(&svc.logger)
	require.NoError(t, svc.refuseNonHumanIdentitySignIn(withProject("proj-1"), &User{ID: "user-1", Kind: UserKindHuman}, "", ""))
	assert.Empty(t, logs.All(), "a human's sign-in is not refused here")
}

// A non-human identity that administers a tenant is refused what it may not
// do there, and the refusal is logged with the audit trail's reason.
func TestNonHumanTenantAdminRefusals_AreLogged(t *testing.T) {
	f := newInvitationRoleFixture(t)
	logs := refusalLines(&f.svc.logger)

	_, err := f.invite(invBotID, RoleAdmin)

	require.ErrorIs(t, err, ErrPermissionDenied)
	fields := onlyRPCRefusal(t, logs)
	assert.Equal(t, string(refusal.NonHumanGrant), fields["reason"])
	assert.Equal(t, invBotID, fields["user_id"])
	assert.Equal(t, mTestTenant, fields["tenant_id"])
	assert.Equal(t, mTestProject, fields["project_id"])
	assert.Equal(t, 1, f.audit.countByEventTypeAndDetail(string(audit.EventTenantAdminRefused), "reason", string(refusal.NonHumanGrant)))
}
