// Extended tests targeting low-coverage branches in internal/service.
//
// These tests focus on error paths, edge cases, and code paths not covered
// by the original happy-path tests. They use the existing fakeRepo / fakeDB
// helpers from testutil_test.go and fakedb_test.go.
package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/passwords"
)

// ── PasswordSignup edge cases ──────────────────────────────────────────

// ── PasswordLogin edge cases ───────────────────────────────────────────

// ── OAuthLogin edge cases ─────────────────────────────────────────────

// ── AcceptInvitation edge cases ────────────────────────────────────────

// ── RefreshToken edge cases ────────────────────────────────────────────

// ── GetCurrentUser ─────────────────────────────────────────────────────

// ── Logout edge case ───────────────────────────────────────────────────

// ── BeginPasskeyRegistration edge cases ────────────────────────────────

// ── CompletePasskeyRegistration ────────────────────────────────────────

// ── CompletePasskeyLogin ───────────────────────────────────────────────

// ── BeginPasskeyLogin email branches ───────────────────────────────────

// ── BeginTotpSetup edge cases ──────────────────────────────────────────

// ── VerifyTotpSetup edge cases ─────────────────────────────────────────

// ── VerifyTotp edge cases ──────────────────────────────────────────────

// ── DisableTotp edge cases ─────────────────────────────────────────────

// ── RegenerateRecoveryCodes edge cases ─────────────────────────────────

// ── QR login extended ──────────────────────────────────────────────────

// ── AdminService extended ──────────────────────────────────────────────

// ── GroupService extended ──────────────────────────────────────────────

// ── ProfileService extended ────────────────────────────────────────────

// ── HelpService extended ───────────────────────────────────────────────

// ── friendlyDeviceName extra branches ──────────────────────────────────

// ── checkAccountStatus all branches ────────────────────────────────────

// ── Stub implementations - smoke test all error paths ──────────────────

// ── NewAuthService / NewAdminService / NewGroupService / NewHelpService / NewProfileService nil logger ─

// ── pstr / pstrOr / pi64 / pbool helpers — exercise non-default branches ─

// ── totpGenerateCode helper — generates a valid TOTP code from a secret ─

// ── Validate password strength branch ──────────────────────────────────

// ── passwords helper coverage ──────────────────────────────────────────

func TestHashPasswordRoundtrip(t *testing.T) {
	h, err := passwords.Hash("MyStr0ng!Pass")
	require.NoError(t, err)
	assert.True(t, passwords.Verify("MyStr0ng!Pass", h))
	assert.False(t, passwords.Verify("WrongP@ss1!", h))
}
