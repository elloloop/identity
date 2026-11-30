package service

import (
	"fmt"
	"time"
)

// IsActiveNonHumanIdentity reports whether u is what
// NonHumanIdentityRepository calls an active non-human identity: an account
// of that kind whose status is active. A store that judges in Go judges by
// it; one that judges in SQL writes the same rule there.
func (u *User) IsActiveNonHumanIdentity() bool {
	return u.IsAgent() && isActiveStatus(u.Status)
}

// CheckNew returns ErrInvalidArgument when a store must not insert k, to
// expire lifetime after it is created: a key without an id, an identity, a
// public key or one of the two algorithms, or one that would expire no later
// than it is created. Every store applies it before it reads anything, so
// that they refuse the same keys.
func (k *NonHumanIdentityKey) CheckNew(lifetime time.Duration) error {
	switch {
	case k == nil:
		return fmt.Errorf("%w: no key", ErrInvalidArgument)
	case k.ID == "":
		return fmt.Errorf("%w: key without an id", ErrInvalidArgument)
	case k.IdentityID == "":
		return fmt.Errorf("%w: key without an identity", ErrInvalidArgument)
	case len(k.PublicKey) == 0:
		return fmt.Errorf("%w: key without a public key", ErrInvalidArgument)
	case k.Algorithm != NonHumanIdentityKeyES256 && k.Algorithm != NonHumanIdentityKeyEdDSA:
		return fmt.Errorf("%w: key algorithm %q", ErrInvalidArgument, k.Algorithm)
	case lifetime.Milliseconds() < 1:
		return fmt.Errorf("%w: key lifetime %s", ErrInvalidArgument, lifetime)
	}
	return nil
}

// Check returns ErrInvalidArgument when a store must not rotate by r: a next
// key that CheckNew refuses, one that is not the signing identity's own
// (IdentityID and CreatedBy are both the identity that signed), so that a key
// of one identity can never add a key to another, or a negative overlap.
func (r NonHumanIdentityKeyRotation) Check() error {
	if err := r.Next.CheckNew(r.Lifetime); err != nil {
		return err
	}
	switch {
	case r.Next.IdentityID != r.Use.IdentityID:
		return fmt.Errorf("%w: next key is for identity %q, not %q", ErrInvalidArgument, r.Next.IdentityID, r.Use.IdentityID)
	case r.Next.CreatedBy != r.Use.IdentityID:
		return fmt.Errorf("%w: next key was created by %q, not by identity %q", ErrInvalidArgument, r.Next.CreatedBy, r.Use.IdentityID)
	case r.Overlap < 0:
		return fmt.Errorf("%w: key overlap %s", ErrInvalidArgument, r.Overlap)
	}
	return nil
}

// CheckNew returns ErrInvalidArgument when a store must not insert s under
// limits: a session without a sid, an identity or a key, or a negative limit.
func (s *NonHumanIdentitySession) CheckNew(limits NonHumanIdentitySessionLimits) error {
	switch {
	case s == nil:
		return fmt.Errorf("%w: no session", ErrInvalidArgument)
	case s.SID == "":
		return fmt.Errorf("%w: session without a sid", ErrInvalidArgument)
	case s.IdentityID == "":
		return fmt.Errorf("%w: session without an identity", ErrInvalidArgument)
	case s.KeyID == "":
		return fmt.Errorf("%w: session without a key", ErrInvalidArgument)
	case limits.Idle < 0 || limits.Absolute < 0:
		return fmt.Errorf("%w: negative session limit", ErrInvalidArgument)
	case limits.Idle > 0 && limits.Idle.Milliseconds() < 1, limits.Absolute > 0 && limits.Absolute.Milliseconds() < 1:
		return fmt.Errorf("%w: session limit shorter than a millisecond", ErrInvalidArgument)
	}
	return nil
}
