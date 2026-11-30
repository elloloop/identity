package service

import (
	"errors"
	"testing"
	"time"
)

func validNonHumanIdentityKey() *NonHumanIdentityKey {
	return &NonHumanIdentityKey{
		ID: "key-1", IdentityID: "identity-1", Algorithm: NonHumanIdentityKeyES256,
		PublicKey: []byte("public"), CreatedBy: NonHumanIdentityKeyCreatedByOperator,
	}
}

func TestNonHumanIdentityKeyCheckNew(t *testing.T) {
	cases := []struct {
		name     string
		edit     func(k *NonHumanIdentityKey) *NonHumanIdentityKey
		lifetime time.Duration
		valid    bool
	}{
		{"valid es256", func(k *NonHumanIdentityKey) *NonHumanIdentityKey { return k }, time.Hour, true},
		{"valid eddsa", func(k *NonHumanIdentityKey) *NonHumanIdentityKey { k.Algorithm = NonHumanIdentityKeyEdDSA; return k }, time.Hour, true},
		{"shortest lifetime", func(k *NonHumanIdentityKey) *NonHumanIdentityKey { return k }, time.Millisecond, true},
		{"nil key", func(*NonHumanIdentityKey) *NonHumanIdentityKey { return nil }, time.Hour, false},
		{"no id", func(k *NonHumanIdentityKey) *NonHumanIdentityKey { k.ID = ""; return k }, time.Hour, false},
		{"no identity", func(k *NonHumanIdentityKey) *NonHumanIdentityKey { k.IdentityID = ""; return k }, time.Hour, false},
		{"no public key", func(k *NonHumanIdentityKey) *NonHumanIdentityKey { k.PublicKey = nil; return k }, time.Hour, false},
		{"unknown algorithm", func(k *NonHumanIdentityKey) *NonHumanIdentityKey { k.Algorithm = "rsa"; return k }, time.Hour, false},
		{"zero lifetime", func(k *NonHumanIdentityKey) *NonHumanIdentityKey { return k }, 0, false},
		{"negative lifetime", func(k *NonHumanIdentityKey) *NonHumanIdentityKey { return k }, -time.Hour, false},
		{"lifetime under a millisecond", func(k *NonHumanIdentityKey) *NonHumanIdentityKey { return k }, time.Microsecond, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.edit(validNonHumanIdentityKey()).CheckNew(c.lifetime)
			if c.valid != (err == nil) || (err != nil && !errors.Is(err, ErrInvalidArgument)) {
				t.Fatalf("CheckNew = %v, want valid=%v and ErrInvalidArgument otherwise", err, c.valid)
			}
		})
	}
}

func TestNonHumanIdentityKeyRotationCheck(t *testing.T) {
	valid := func() NonHumanIdentityKeyRotation {
		next := validNonHumanIdentityKey()
		next.ID, next.CreatedBy = "key-2", "identity-1"
		return NonHumanIdentityKeyRotation{
			Use:  NonHumanIdentityAssertionUse{IdentityID: "identity-1", KeyID: "key-1"},
			Next: next, Lifetime: time.Hour, Overlap: time.Minute,
		}
	}
	cases := []struct {
		name  string
		edit  func(r *NonHumanIdentityKeyRotation)
		valid bool
	}{
		{"valid", func(*NonHumanIdentityKeyRotation) {}, true},
		{"no overlap", func(r *NonHumanIdentityKeyRotation) { r.Overlap = 0 }, true},
		{"no next key", func(r *NonHumanIdentityKeyRotation) { r.Next = nil }, false},
		{"next key refused by CheckNew", func(r *NonHumanIdentityKeyRotation) { r.Next.PublicKey = nil }, false},
		{"zero lifetime", func(r *NonHumanIdentityKeyRotation) { r.Lifetime = 0 }, false},
		{"next key for another identity", func(r *NonHumanIdentityKeyRotation) { r.Next.IdentityID = "identity-2" }, false},
		{"next key created by another identity", func(r *NonHumanIdentityKeyRotation) { r.Next.CreatedBy = "identity-2" }, false},
		{"next key created by the operator", func(r *NonHumanIdentityKeyRotation) { r.Next.CreatedBy = NonHumanIdentityKeyCreatedByOperator }, false},
		{"negative overlap", func(r *NonHumanIdentityKeyRotation) { r.Overlap = -time.Second }, false},
		{"no signing identity", func(r *NonHumanIdentityKeyRotation) { r.Use.IdentityID = "" }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := valid()
			c.edit(&r)
			err := r.Check()
			if c.valid != (err == nil) || (err != nil && !errors.Is(err, ErrInvalidArgument)) {
				t.Fatalf("Check = %v, want valid=%v and ErrInvalidArgument otherwise", err, c.valid)
			}
		})
	}
}

func TestNonHumanIdentitySessionCheckNew(t *testing.T) {
	valid := func() *NonHumanIdentitySession {
		return &NonHumanIdentitySession{SID: "sid-1", IdentityID: "identity-1", KeyID: "key-1"}
	}
	cases := []struct {
		name   string
		edit   func(s *NonHumanIdentitySession) *NonHumanIdentitySession
		limits NonHumanIdentitySessionLimits
		valid  bool
	}{
		{"no limits", func(s *NonHumanIdentitySession) *NonHumanIdentitySession { return s }, NonHumanIdentitySessionLimits{}, true},
		{"both limits", func(s *NonHumanIdentitySession) *NonHumanIdentitySession { return s }, NonHumanIdentitySessionLimits{Idle: time.Minute, Absolute: time.Hour}, true},
		{"nil session", func(*NonHumanIdentitySession) *NonHumanIdentitySession { return nil }, NonHumanIdentitySessionLimits{}, false},
		{"no sid", func(s *NonHumanIdentitySession) *NonHumanIdentitySession { s.SID = ""; return s }, NonHumanIdentitySessionLimits{}, false},
		{"no identity", func(s *NonHumanIdentitySession) *NonHumanIdentitySession { s.IdentityID = ""; return s }, NonHumanIdentitySessionLimits{}, false},
		{"no key", func(s *NonHumanIdentitySession) *NonHumanIdentitySession { s.KeyID = ""; return s }, NonHumanIdentitySessionLimits{}, false},
		{"negative idle", func(s *NonHumanIdentitySession) *NonHumanIdentitySession { return s }, NonHumanIdentitySessionLimits{Idle: -time.Second}, false},
		{"negative absolute", func(s *NonHumanIdentitySession) *NonHumanIdentitySession { return s }, NonHumanIdentitySessionLimits{Absolute: -time.Second}, false},
		{"idle under a millisecond", func(s *NonHumanIdentitySession) *NonHumanIdentitySession { return s }, NonHumanIdentitySessionLimits{Idle: time.Microsecond}, false},
		{"absolute under a millisecond", func(s *NonHumanIdentitySession) *NonHumanIdentitySession { return s }, NonHumanIdentitySessionLimits{Absolute: time.Microsecond}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.edit(valid()).CheckNew(c.limits)
			if c.valid != (err == nil) || (err != nil && !errors.Is(err, ErrInvalidArgument)) {
				t.Fatalf("CheckNew = %v, want valid=%v and ErrInvalidArgument otherwise", err, c.valid)
			}
		})
	}
}

func TestUserIsActiveNonHumanIdentity(t *testing.T) {
	cases := []struct {
		name string
		user User
		want bool
	}{
		{"active non-human identity", User{Kind: UserKindNonHuman, Status: StatusActive}, true},
		{"non-human identity with no status", User{Kind: UserKindNonHuman}, true},
		{"deactivated non-human identity", User{Kind: UserKindNonHuman, Status: StatusDeactivated}, false},
		{"active human", User{Kind: UserKindHuman, Status: StatusActive}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.user.IsActiveNonHumanIdentity(); got != c.want {
				t.Fatalf("IsActiveNonHumanIdentity = %v, want %v", got, c.want)
			}
		})
	}
}
