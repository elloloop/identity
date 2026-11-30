package service

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/jwt"
)

// Red-team reproduction for ADR-0025 §8, "Nobody gives a role above their
// own", and G6 (no escalation). It FAILS while the defect is present.
//
// A project role is admin, member or guest (assignableRole, the proto and
// docs/IDENTITY.md): guest is the account that may sign in and holds no other
// standing. roleRanks knows only member, admin and owner, so guest ranks as a
// member wherever a role is compared, and CreateNonHumanIdentity gives every
// new identity RoleMember whoever made it. A guest therefore makes an identity
// whose role, stored and in its tokens' role claim, is above the guest's own,
// enrolls its key, and holds a member's token.
func TestRedteamMerge_GuestMakesAMemberIdentity(t *testing.T) {
	f := newNHIFixture(t)
	guest := f.stranger
	f.repo.mu.Lock()
	guest.Role = roleGuest
	f.repo.mu.Unlock()
	const guestSID = "guest-session"
	f.session(t, guestSID, guest.ID, true)
	caller := f.human(guest, guestSID)

	identity, err := f.svc.CreateNonHumanIdentity(f.ctx, caller, "Builder", "", "", "")
	if err != nil {
		// Refusing a guest outright is one way to hold the rule.
		return
	}
	assert.NotEqual(t, RoleMember, identity.Role, "a guest's identity must not hold a role above the guest's")

	// The guest then enrolls a key (the reach rule does not stop it either,
	// since guest and member rank alike) and signs the identity in.
	k := newNHIKey(t, false)
	key, err := f.svc.AddNonHumanIdentityKey(f.ctx, caller, NonHumanIdentityKeyRequest{
		IdentityID: identity.ID, Name: "runtime", Algorithm: k.stored, PublicKey: k.der,
	})
	require.NoError(t, err)
	k.id = key.ID
	jti, err := jwt.NewNonHumanIdentityJTI()
	require.NoError(t, err)
	compact, err := jwt.SignNonHumanIdentityAssertion(&jwt.NonHumanIdentityAssertion{
		Type: jwt.NonHumanIdentityAssertionType, KeyID: k.id, Issuer: identity.ID, Subject: identity.ID,
		Audience: jwt.NonHumanIdentityAudience(nhiTestIssuer, nhiTestProject),
		IssuedAt: f.now.Unix(), ExpiresAt: f.now.Add(time.Minute).Unix(), JWTID: jti,
	}, k.signer)
	require.NoError(t, err)
	token, err := f.svc.SignInNonHumanIdentity(f.ctx, compact, "203.0.113.5", "runtime/1")
	require.NoError(t, err)
	claims, err := jwt.VerifyAccessToken(token.AccessToken, f.svc.signer, "", "", false)
	require.NoError(t, err)
	assert.NotEqual(t, RoleMember, claims.Role, "a guest must not come to hold a token whose role is member")
}
