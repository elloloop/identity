package service

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// ── G1: keys only, ES256 and EdDSA, the public half alone ───────────────

// ── G2: enrollment is a human's one approval ────────────────────────────

// ── G3, G4, G10, G11: sign-in, renewal, no refresh token ─────────────────

// ── G5: rotation ─────────────────────────────────────────────────────────

// ── G6: no escalation ────────────────────────────────────────────────────

// ── G7, G8: orphans and dormancy, under the project's policy ────────────

// ── G9: kill switches ────────────────────────────────────────────────────

// ── D9: the owner answers for the identity, and does not run it ─────────

// ── G12: allowed networks ────────────────────────────────────────────────

// ── G13: caps per owner, and the per-identity rate limit ─────────────────

// ── D7: the identity's own sessions, and the human calls it is refused ──

// ── Kind on every token (G10) ────────────────────────────────────────────

// ── Settings (D10) ───────────────────────────────────────────────────────

func TestProjectNonHumanIdentitiesConfig_ValidatesFailClosed(t *testing.T) {
	zero, seven, sixtyNine := 0, 7, 6
	_ = sixtyNine
	for _, ok := range []ProjectNonHumanIdentitiesConfig{
		{},
		{WhoMayCreate: NonHumanIdentityCreatorsAdmins, MaxPerOwner: 500, RotationOverlapHours: 168, EnrollmentReauthMaxAgeSeconds: 60, AccessTokenSeconds: 900, DormantSuspendDays: &zero, OrphanGraceDays: &zero},
		{DormantSuspendDays: &seven},
	} {
		assert.NoError(t, ok.validate(), "%+v", ok)
	}
	six, ninetyOne, negative := 6, 91, -1
	for name, bad := range map[string]ProjectNonHumanIdentitiesConfig{
		"who_may_create":           {WhoMayCreate: "everyone"},
		"max_per_owner":            {MaxPerOwner: 501},
		"rotation_overlap_hours":   {RotationOverlapHours: 169},
		"enrollment_reauth low":    {EnrollmentReauthMaxAgeSeconds: 59},
		"access_token_seconds":     {AccessTokenSeconds: 901},
		"dormant below seven":      {DormantSuspendDays: &six},
		"orphan grace above":       {OrphanGraceDays: &ninetyOne},
		"orphan grace negative":    {OrphanGraceDays: &negative},
		"max_per_owner negative":   {MaxPerOwner: -1},
		"access_token_seconds low": {AccessTokenSeconds: 59},
	} {
		err := bad.validate()
		assert.ErrorIs(t, err, ErrInvalidArgument, name)
		assert.True(t, strings.Contains(err.Error(), "non_human_identities."), name)
	}
	policy := ProjectNonHumanIdentitiesConfig{}.sweepPolicy()
	assert.Equal(t, 90*24*time.Hour, policy.Dormant)
	assert.Equal(t, 7*24*time.Hour, policy.OrphanGrace)
	assert.Equal(t, time.Duration(0), ProjectNonHumanIdentitiesConfig{DormantSuspendDays: &zero}.sweepPolicy().Dormant, "0 turns dormancy off")
}
