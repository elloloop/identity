package service

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestNonHumanPolicyOf(t *testing.T) {
	t.Parallel()
	day := int64(24 * time.Hour / time.Millisecond)
	minute := time.Minute.Milliseconds()
	days := func(n int) *int { return &n }
	no := false

	defaults := NonHumanPolicy{
		WhoMayCreate:      NonHumanIdentityCreatorsMembers,
		MaxPerOwner:       25,
		SelfRotation:      true,
		RotationOverlapMs: day,
		EnrolWithinMs:     5 * minute,
		TokenLastsSeconds: 300,
		DormantMs:         90 * day,
		OrphanGraceMs:     7 * day,
	}
	atOnce := defaults
	atOnce.DormantMs, atOnce.OrphanGraceMs = 0, 0

	for _, tc := range []struct {
		name  string
		scope *ProjectScope
		want  NonHumanPolicy
	}{
		{"no project at all", nil, defaults},
		{"a project that sets nothing", &ProjectScope{}, defaults},
		{
			"every value set",
			&ProjectScope{NonHumanIdentities: ProjectNonHumanIdentitiesConfig{
				WhoMayCreate:                  NonHumanIdentityCreatorsAdmins,
				MaxPerOwner:                   3,
				SelfRotation:                  &no,
				RotationOverlapHours:          48,
				EnrollmentReauthMaxAgeSeconds: 120,
				AccessTokenSeconds:            600,
				DormantSuspendDays:            days(14),
				OrphanGraceDays:               days(1),
				AllowAdminRoles:               true,
			}},
			NonHumanPolicy{
				WhoMayCreate:      NonHumanIdentityCreatorsAdmins,
				MaxPerOwner:       3,
				RotationOverlapMs: 2 * day,
				EnrolWithinMs:     2 * minute,
				TokenLastsSeconds: 600,
				DormantMs:         14 * day,
				OrphanGraceMs:     day,
				AdminRoles:        true,
			},
		},
		{
			"a zero that is a choice is not taken for a missing value",
			&ProjectScope{NonHumanIdentities: ProjectNonHumanIdentitiesConfig{DormantSuspendDays: days(0), OrphanGraceDays: days(0)}},
			atOnce,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := NonHumanPolicyOf(tc.scope)
			assert.Equal(t, tc.want, got)

			section := nonHumanIdentitiesConfig(tc.scope)
			assert.Equal(t, section.whoMayCreate(), got.WhoMayCreate)
			assert.Equal(t, section.maxPerOwner(), got.MaxPerOwner)
			assert.Equal(t, section.selfRotation(), got.SelfRotation)
			assert.Equal(t, section.rotationOverlap(), milliseconds(got.RotationOverlapMs))
			assert.Equal(t, section.enrollmentReauthMaxAge(), milliseconds(got.EnrolWithinMs))
			assert.Equal(t, section.accessTokenLifetime(), time.Duration(got.TokenLastsSeconds)*time.Second)
			assert.Equal(t, section.sweepPolicy().Dormant, milliseconds(got.DormantMs))
			assert.Equal(t, section.sweepPolicy().OrphanGrace, milliseconds(got.OrphanGraceMs))
		})
	}
}

func milliseconds(n int64) time.Duration { return time.Duration(n) * time.Millisecond }
