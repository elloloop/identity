package service

import (
	"fmt"
	"strings"
	"time"
)

// Who may create a non-human identity in a project
// (non_human_identities.who_may_create).
const (
	// NonHumanIdentityCreatorsMembers lets any active human of the project
	// create one it owns.
	NonHumanIdentityCreatorsMembers = "members"
	// NonHumanIdentityCreatorsAdmins lets only a project admin, or the
	// operator, create one.
	NonHumanIdentityCreatorsAdmins = "admins"
)

// nonHumanIdentityCreators are the values who_may_create takes.
var nonHumanIdentityCreators = []string{NonHumanIdentityCreatorsMembers, NonHumanIdentityCreatorsAdmins}

const (
	defaultNonHumanIdentitiesMaxPerOwner = 25
	// maxNonHumanIdentitiesMaxPerOwner is one listing page, so an owner's
	// identities are always listed whole.
	maxNonHumanIdentitiesMaxPerOwner = MaxUserListLimit

	defaultNonHumanIdentityRotationOverlapHours = 24
	maxNonHumanIdentityRotationOverlapHours     = 168

	defaultNonHumanIdentityEnrollmentReauthSeconds = 300
	minNonHumanIdentityEnrollmentReauthSeconds     = 60
	maxNonHumanIdentityEnrollmentReauthSeconds     = 900

	defaultNonHumanIdentityAccessTokenSeconds = 300
	minNonHumanIdentityAccessTokenSeconds     = 60
	maxNonHumanIdentityAccessTokenSeconds     = 900

	defaultNonHumanIdentityDormantSuspendDays = 90
	minNonHumanIdentityDormantSuspendDays     = 7
	maxNonHumanIdentityDormantSuspendDays     = 365

	defaultNonHumanIdentityOrphanGraceDays = 7
	maxNonHumanIdentityOrphanGraceDays     = 90

	hoursPerDay = 24
)

// ProjectNonHumanIdentitiesConfig is a project's policy for its non-human
// identities. Every field has a default, so a project that configures none
// gets the defaults. A count or a time that may not be zero is 0 for its
// default; dormant_suspend_days and orphan_grace_days take 0 as a value, so
// they are absent (null) for theirs, as is self_rotation, whose default is
// true.
type ProjectNonHumanIdentitiesConfig struct {
	// WhoMayCreate is NonHumanIdentityCreatorsMembers (the default, also "")
	// or NonHumanIdentityCreatorsAdmins.
	WhoMayCreate string `json:"who_may_create"`
	// MaxPerOwner caps the identities one human owns. 0 selects 25; at most
	// 500.
	MaxPerOwner int `json:"max_per_owner"`
	// SelfRotation lets an identity add its next key on the word of its
	// current one. Absent is true.
	SelfRotation *bool `json:"self_rotation"`
	// RotationOverlapHours is how long a key keeps working after it signed a
	// rotation. 0 selects 24; at most 168.
	RotationOverlapHours int `json:"rotation_overlap_hours"`
	// EnrollmentReauthMaxAgeSeconds is how recently a human must have signed
	// in to add a key. 0 selects 300; else 60 to 900.
	EnrollmentReauthMaxAgeSeconds int `json:"enrollment_reauth_max_age_seconds"`
	// AccessTokenSeconds is how long an identity's access token lasts. 0
	// selects 300; else 60 to 900.
	AccessTokenSeconds int `json:"access_token_seconds"`
	// DormantSuspendDays suspends an identity idle that long. Absent selects
	// 90; 0 turns it off; else 7 to 365.
	DormantSuspendDays *int `json:"dormant_suspend_days"`
	// OrphanGraceDays is how long an identity whose owner was deleted keeps
	// working before it is suspended. Absent selects 7; 0 to 90.
	OrphanGraceDays *int `json:"orphan_grace_days"`
	// AllowAdminRoles lets an identity hold the project's or a tenant's admin
	// role. Off, nobody may give it one.
	AllowAdminRoles bool `json:"allow_admin_roles"`
}

func outOfRange(field string, low, high, value int) error {
	return fmt.Errorf("%w: non_human_identities.%s must be between %d and %d, not %d", ErrInvalidArgument, field, low, high, value)
}

func (c ProjectNonHumanIdentitiesConfig) validate() error {
	switch strings.TrimSpace(c.WhoMayCreate) {
	case "", NonHumanIdentityCreatorsMembers, NonHumanIdentityCreatorsAdmins:
	default:
		return fmt.Errorf("%w: non_human_identities.who_may_create must be %q or %q", ErrInvalidArgument, NonHumanIdentityCreatorsMembers, NonHumanIdentityCreatorsAdmins)
	}
	if c.MaxPerOwner < 0 || c.MaxPerOwner > maxNonHumanIdentitiesMaxPerOwner {
		return outOfRange("max_per_owner", 0, maxNonHumanIdentitiesMaxPerOwner, c.MaxPerOwner)
	}
	if c.RotationOverlapHours < 0 || c.RotationOverlapHours > maxNonHumanIdentityRotationOverlapHours {
		return outOfRange("rotation_overlap_hours", 0, maxNonHumanIdentityRotationOverlapHours, c.RotationOverlapHours)
	}
	if v := c.EnrollmentReauthMaxAgeSeconds; v != 0 && (v < minNonHumanIdentityEnrollmentReauthSeconds || v > maxNonHumanIdentityEnrollmentReauthSeconds) {
		return outOfRange("enrollment_reauth_max_age_seconds", minNonHumanIdentityEnrollmentReauthSeconds, maxNonHumanIdentityEnrollmentReauthSeconds, v)
	}
	if v := c.AccessTokenSeconds; v != 0 && (v < minNonHumanIdentityAccessTokenSeconds || v > maxNonHumanIdentityAccessTokenSeconds) {
		return outOfRange("access_token_seconds", minNonHumanIdentityAccessTokenSeconds, maxNonHumanIdentityAccessTokenSeconds, v)
	}
	if p := c.DormantSuspendDays; p != nil && *p != 0 && (*p < minNonHumanIdentityDormantSuspendDays || *p > maxNonHumanIdentityDormantSuspendDays) {
		return outOfRange("dormant_suspend_days", minNonHumanIdentityDormantSuspendDays, maxNonHumanIdentityDormantSuspendDays, *p)
	}
	if p := c.OrphanGraceDays; p != nil && (*p < 0 || *p > maxNonHumanIdentityOrphanGraceDays) {
		return outOfRange("orphan_grace_days", 0, maxNonHumanIdentityOrphanGraceDays, *p)
	}
	return nil
}

func positiveOr(v, fallback int) int {
	if v > 0 {
		return v
	}
	return fallback
}

// whoMayCreate is who may create an identity: a NonHumanIdentityCreators
// value, members when the project sets none.
func (c ProjectNonHumanIdentitiesConfig) whoMayCreate() string {
	if strings.TrimSpace(c.WhoMayCreate) == NonHumanIdentityCreatorsAdmins {
		return NonHumanIdentityCreatorsAdmins
	}
	return NonHumanIdentityCreatorsMembers
}

func (c ProjectNonHumanIdentitiesConfig) maxPerOwner() int {
	return positiveOr(c.MaxPerOwner, defaultNonHumanIdentitiesMaxPerOwner)
}

func (c ProjectNonHumanIdentitiesConfig) selfRotation() bool {
	return c.SelfRotation == nil || *c.SelfRotation
}

func (c ProjectNonHumanIdentitiesConfig) rotationOverlap() time.Duration {
	return time.Duration(positiveOr(c.RotationOverlapHours, defaultNonHumanIdentityRotationOverlapHours)) * time.Hour
}

func (c ProjectNonHumanIdentitiesConfig) enrollmentReauthMaxAge() time.Duration {
	return time.Duration(positiveOr(c.EnrollmentReauthMaxAgeSeconds, defaultNonHumanIdentityEnrollmentReauthSeconds)) * time.Second
}

func (c ProjectNonHumanIdentitiesConfig) accessTokenLifetime() time.Duration {
	return time.Duration(positiveOr(c.AccessTokenSeconds, defaultNonHumanIdentityAccessTokenSeconds)) * time.Second
}

// sweepPolicy is what the sweep holds the project's identities to.
func (c ProjectNonHumanIdentitiesConfig) sweepPolicy() NonHumanIdentitySweepPolicy {
	dormant, grace := defaultNonHumanIdentityDormantSuspendDays, defaultNonHumanIdentityOrphanGraceDays
	if c.DormantSuspendDays != nil {
		dormant = *c.DormantSuspendDays
	}
	if c.OrphanGraceDays != nil {
		grace = *c.OrphanGraceDays
	}
	day := hoursPerDay * time.Hour
	return NonHumanIdentitySweepPolicy{Dormant: time.Duration(dormant) * day, OrphanGrace: time.Duration(grace) * day}
}

// nonHumanIdentitiesConfig is the request's project's policy; the defaults
// when the request carries no project scope.
func nonHumanIdentitiesConfig(scope *ProjectScope) ProjectNonHumanIdentitiesConfig {
	if scope == nil {
		return ProjectNonHumanIdentitiesConfig{}
	}
	return scope.NonHumanIdentities
}

// NonHumanPolicy is a project's policy for its non-human identities with every
// default applied.
type NonHumanPolicy struct {
	// WhoMayCreate is NonHumanIdentityCreatorsMembers or
	// NonHumanIdentityCreatorsAdmins.
	WhoMayCreate string
	MaxPerOwner  int
	SelfRotation bool
	// RotationOverlapMs is how long a key keeps working after it signed a
	// rotation.
	RotationOverlapMs int64
	// EnrolWithinMs is how recent a person's sign-in has to be to add a key.
	EnrolWithinMs     int64
	TokenLastsSeconds int64
	// DormantMs is how long an identity may be idle before it is suspended;
	// 0 is for ever. OrphanGraceMs is how long one without an owner keeps
	// working; 0 is not at all.
	DormantMs     int64
	OrphanGraceMs int64
	AdminRoles    bool
}

// NonHumanPolicyOf is the policy of scope's project for its non-human
// identities; the defaults when there is no scope.
func NonHumanPolicyOf(scope *ProjectScope) NonHumanPolicy {
	c := nonHumanIdentitiesConfig(scope)
	sweep := c.sweepPolicy()
	return NonHumanPolicy{
		WhoMayCreate:      c.whoMayCreate(),
		MaxPerOwner:       c.maxPerOwner(),
		SelfRotation:      c.selfRotation(),
		RotationOverlapMs: c.rotationOverlap().Milliseconds(),
		EnrolWithinMs:     c.enrollmentReauthMaxAge().Milliseconds(),
		TokenLastsSeconds: int64(c.accessTokenLifetime() / time.Second),
		DormantMs:         sweep.Dormant.Milliseconds(),
		OrphanGraceMs:     sweep.OrphanGrace.Milliseconds(),
		AdminRoles:        c.AllowAdminRoles,
	}
}
