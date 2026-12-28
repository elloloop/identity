package service

import (
	"time"
)

// The algorithms a non-human identity's key signs with, as they are stored.
const (
	// NonHumanIdentityKeyES256 is ECDSA over P-256 with SHA-256.
	NonHumanIdentityKeyES256 = "es256"
	// NonHumanIdentityKeyEdDSA is Ed25519.
	NonHumanIdentityKeyEdDSA = "eddsa"
)

// NonHumanIdentitySweepPolicy is what a project lets its non-human
// identities be. An active identity is orphaned once now - UnownedSinceMs >=
// OrphanGrace, so a zero OrphanGrace suspends an unowned identity at the
// next sweep. It is dormant once now - (its LastActiveAtMs, or its account's
// creation when that is zero) >= Dormant. Zero Dormant suspends none for
// dormancy.
type NonHumanIdentitySweepPolicy struct {
	Dormant     time.Duration
	OrphanGrace time.Duration
}
