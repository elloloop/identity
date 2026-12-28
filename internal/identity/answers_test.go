package identity

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/refusal"
)

// An id that is not the tenant's own is not found, whoever else has it.
func TestWhatIsNotTheTenantsIsNotFound(t *testing.T) {
	t.Parallel()
	for reason, made := range map[refusal.Reason]func() *Refusal{
		refusal.DomainUnknown:      NoSuchDomain,
		refusal.ConnectionNotFound: NoSuchConnection,
		refusal.InvitationNotFound: NoSuchInvitation,
	} {
		no := made()
		assert.Equal(t, connect.CodeNotFound, no.Code, "%s", reason)
		assert.Equal(t, reason, no.Reason)
		assert.NotEmpty(t, no.Say, "%s", reason)
	}
}

// An account that waits for its deletion signs in, as that is what calls the deletion off.
func TestStatusCanSignIn(t *testing.T) {
	t.Parallel()
	assert.True(t, StatusCanSignIn(StatusActive))
	assert.True(t, StatusCanSignIn(StatusPendingDeletion))
	assert.False(t, StatusCanSignIn(StatusSuspended))
	assert.False(t, StatusCanSignIn("something else"))
}

func TestIsNonHumanIdentity(t *testing.T) {
	t.Parallel()
	var nobody *User
	assert.False(t, nobody.IsNonHumanIdentity())
	assert.False(t, (&User{Kind: UserKindHuman}).IsNonHumanIdentity())
	assert.True(t, (&User{Kind: UserKindNonHuman}).IsNonHumanIdentity())
}

func TestIsManagedSetup(t *testing.T) {
	t.Parallel()
	assert.True(t, (&TenantInvitation{UserID: "ann"}).IsManagedSetup())
	assert.False(t, (&TenantInvitation{}).IsManagedSetup())
}

// A suspension is lifted only with an authority that is not below the one it was made with.
func TestNonHumanIdentityAuthoritiesAreOrdered(t *testing.T) {
	t.Parallel()
	rising := []NonHumanIdentityAuthority{
		NonHumanIdentityAuthorityNone, NonHumanIdentityAuthoritySweep, NonHumanIdentityAuthorityOwner,
		NonHumanIdentityAuthorityTenantAdmin, NonHumanIdentityAuthorityProjectAdmin, NonHumanIdentityAuthorityOperator,
	}
	names := []string{"none", "sweep", "owner", "tenant_admin", "project_admin", "operator"}
	for i, a := range rising {
		assert.True(t, a.Valid(), names[i])
		assert.Equal(t, names[i], a.String())
		for j, b := range rising {
			assert.Equal(t, i > j, a.Outranks(b), "%s above %s", a, b)
		}
	}
	for _, other := range []NonHumanIdentityAuthority{-1, NonHumanIdentityAuthorityOperator + 1} {
		assert.False(t, other.Valid())
		assert.Equal(t, "unknown", other.String())
	}
}
