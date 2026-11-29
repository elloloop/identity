package service

import (
	"fmt"
	"time"
)

const (
	// defaultNonHumanIdentityKeyMaxLifetimeSeconds is how long a non-human
	// identity key may live when its project sets no maximum: 90 days, the
	// usual rotation period of a service credential.
	defaultNonHumanIdentityKeyMaxLifetimeSeconds = 90 * 24 * 60 * 60
	// minNonHumanIdentityKeyLifetimeSeconds is the shortest life a project's
	// maximum, or an approval, may name: an hour. A key must outlive a
	// registration that takes minutes and several of the 300-second tokens it
	// yields, and a smaller number is more likely a mistaken unit than a
	// policy.
	minNonHumanIdentityKeyLifetimeSeconds = 60 * 60
	// maxNonHumanIdentityKeyMaxLifetimeSeconds bounds a project's maximum at
	// a year, so that a person approves every key again at least that often.
	// It is also how long a stopped key's record is kept
	// (NonHumanIdentityKeyRetention).
	maxNonHumanIdentityKeyMaxLifetimeSeconds = 365 * 24 * 60 * 60
)

// MinNonHumanIdentityKeyLifetime is the shortest life an approval may ask
// for.
const MinNonHumanIdentityKeyLifetime = minNonHumanIdentityKeyLifetimeSeconds * time.Second

// ProjectNonHumanIdentityKeysConfig is a project's policy for the non-human
// identity keys registered for its agents. It applies only where the
// deployment serves them (GATEWAY_NON_HUMAN_IDENTITY_KEYS_ENABLED).
type ProjectNonHumanIdentityKeysConfig struct {
	// MaxLifetimeSeconds is the longest a key may live from its
	// registration. 0 selects 7776000 (90 days); otherwise at least 3600 and
	// at most 31536000 (365 days). An approval may ask for less. A key keeps
	// the expiry it was registered with: a change here governs the keys
	// registered after it.
	MaxLifetimeSeconds int `json:"max_lifetime_seconds"`
}

func (c ProjectNonHumanIdentityKeysConfig) validate() error {
	if c.MaxLifetimeSeconds != 0 && (c.MaxLifetimeSeconds < minNonHumanIdentityKeyLifetimeSeconds || c.MaxLifetimeSeconds > maxNonHumanIdentityKeyMaxLifetimeSeconds) {
		return fmt.Errorf("%w: non_human_identity_keys.max_lifetime_seconds must be 0 or between %d and %d (0 selects %d)",
			ErrInvalidArgument, minNonHumanIdentityKeyLifetimeSeconds, maxNonHumanIdentityKeyMaxLifetimeSeconds, defaultNonHumanIdentityKeyMaxLifetimeSeconds)
	}
	return nil
}

func (c ProjectNonHumanIdentityKeysConfig) maxLifetime() time.Duration {
	if c.MaxLifetimeSeconds > 0 {
		return time.Duration(c.MaxLifetimeSeconds) * time.Second
	}
	return defaultNonHumanIdentityKeyMaxLifetimeSeconds * time.Second
}

// nonHumanIdentityKeysConfig is the request's project's key policy; the
// defaults when the request carries no project scope.
func nonHumanIdentityKeysConfig(scope *ProjectScope) ProjectNonHumanIdentityKeysConfig {
	if scope == nil {
		return ProjectNonHumanIdentityKeysConfig{}
	}
	return scope.NonHumanIdentityKeys
}
