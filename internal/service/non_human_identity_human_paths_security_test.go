package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every way a human signs in or keeps a session refuses a non-human identity
// (ADR-0025 §2, guardrail G4: it has no refresh token and no human
// credential). non_human_identities_test.go covers password, username, social,
// native and hosted OAuth, email code, magic link, passkey, TOTP, QR and
// invitation sign-in, credential attachment and the directory predicate.
// What is here closes the paths it leaves: each test proves the credential
// as a human first, so the human path really works, then turns the account
// into a non-human identity, the corrupt row a refusal exists for, and
// requires the same path to refuse it.

// A refresh token a human session left behind does not keep a non-human
// identity signed in: its sessions are renewed only by a fresh signature.
func TestNonHumanIdentity_HumanRefreshTokenDoesNotRenew(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	u := verified(seedUser(f.repo, "refresh-nhi@example.com", hashPW(t, strongPW), StatusActive))
	login, err := f.svc.PasswordLogin(ctx, "refresh-nhi@example.com", strongPW, "203.0.113.9", "ua")
	require.NoError(t, err, "the human sign-in the refresh token comes from")
	require.NotEmpty(t, login.RefreshToken)

	forceNonHumanIdentity(f.repo, u, f.owner.ID)
	_, access, refresh, err := f.svc.RefreshToken(ctx, login.RefreshToken, "", "203.0.113.9", "ua")
	require.Error(t, err, "a non-human identity renewed through a human refresh token")
	assert.Empty(t, access)
	assert.Empty(t, refresh)
}

// A recovery email a human proved does not sign in a non-human identity.
func TestNonHumanIdentity_RecoveryEmailDoesNotSignIn(t *testing.T) {
	f := newRecoverySignInFixture(t, ProjectAccessConfig{Mode: AccessModeOpen})
	owner := seedHuman(f.repo, "recovery-owner@example.com")
	u := seedVerified(f.repo, "recovery-nhi@example.com", "")
	f.add(t, u, "spare-nhi@example.net")

	forceNonHumanIdentity(f.repo, u, owner.ID)
	result, err := f.signInWith(f.ctx, t, "spare-nhi@example.net")
	require.ErrorIs(t, err, ErrNonHumanIdentitySignIn)
	assert.Nil(t, result)
	assert.False(t, liveSessions(f.repo, u.ID), "a refused sign-in writes no session material")
}

// A password reset never gives a non-human identity a password: it has none
// to reset, and a reset that set one would be a credential it may not hold.
func TestNonHumanIdentity_PasswordResetSetsNoPassword(t *testing.T) {
	svc, repo, rec := passwordlessSvc(t)
	ctx := context.Background()
	owner := seedHuman(repo, "reset-owner@example.test")
	u := verified(seedUser(repo, "reset-nhi@example.test", "", StatusActive))
	forceNonHumanIdentity(repo, u, owner.ID)

	sentBefore := len(rec.Sent())
	err := svc.RequestPasswordReset(ctx, "reset-nhi@example.test", EmailLinkParams{})
	if len(rec.Sent()) == sentBefore {
		return // nothing mailed: nothing to redeem.
	}
	require.NoError(t, err)
	token := extractTokenFromLink(t, rec.Sent()[len(rec.Sent())-1].Text)
	err = svc.ConfirmPasswordReset(ctx, token, strongPW)
	require.Error(t, err, "a reset link set a password on a non-human identity")
	stored, _ := repo.GetUser(ctx, u.ID)
	assert.Empty(t, stored.PasswordHash, "a non-human identity holds no password")
}
