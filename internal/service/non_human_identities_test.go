package service

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

// ── Fixture ────────────────────────────────────────────────────────────

// ── Kind and claim ─────────────────────────────────────────────────────

func TestUser_IsNonHumanIdentity(t *testing.T) {
	var nilUser *User
	assert.False(t, nilUser.IsNonHumanIdentity())
	assert.False(t, (&User{}).IsNonHumanIdentity())
	assert.False(t, (&User{Kind: identity.UserKindHuman}).IsNonHumanIdentity())
	assert.True(t, (&User{Kind: identity.UserKindNonHuman}).IsNonHumanIdentity())
}

// ── CreateNonHumanIdentity ────────────────────────────────────────────────────────

// ── The guard: owner or admin, uniform refusal ─────────────────────────

// ── ListNonHumanIdentities ─────────────────────────────────────────────────────────

// ── UpdateNonHumanIdentity ────────────────────────────────────────────────────────

// ── TransferNonHumanIdentity ──────────────────────────────────────────────────────

// ── Deactivate / reactivate / delete ───────────────────────────────────

// ── Sessions: a non-human identity holds none ──────────────────────────────────────

// ── Cascade: ending an owner's access leaves its non-human identities' sessions ──────

// ── Merge: non-human identities follow their owner; a non-human identity is never merged ─────────

// ── Sign-in: a non-human identity has no sign-in method ────────────────────────────

// ── Credentials are never attached to a non-human identity ─────────────────────────

// ── Admin surfaces ─────────────────────────────────────────────────────

// ── Directory ──────────────────────────────────────────────────────────

// ── Events ─────────────────────────────────────────────────────────────
