package tenant

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestADomainIsGivenUp(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	alice := identity.CallerOf(ctx).UserID
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
	main := b.has(ctx, t, acme, "acme.example", domainVerified)
	next := b.has(ctx, t, acme, "acme-next.example", domainVerified)
	b.connections.signsIn(main)
	b.connections.signsIn(next)

	bob, bobs := b.person(ctx, t, "bob", "bob@acme.example")
	carol, carols := b.person(ctx, t, "carol", "carol@acme.example")
	b.place(ctx, t, acme, bobs, identity.RoleMember, identity.PlaceActive)
	b.place(ctx, t, acme, carols, identity.RoleGuest, identity.PlaceActive)
	dave, _ := b.person(ctx, t, "dave", "dave@acme.example")
	people := map[string][]string{bob: {"bob@acme.example"}, carol: {"carol@acme.example"}, dave: {"dave@acme.example"}}

	_, err := b.RemoveDomain(ctx, acme, main.ID)
	refused := domainsRefused(t, err, connect.CodeFailedPrecondition, refusal.DomainInUse)
	details, ok := refused.Detail.(*identitypb.DomainInUseDetails)
	require.True(t, ok)
	assert.Equal(t, int32(1), details.GetMembers())
	assert.Equal(t, int32(1), details.GetGuests())
	for userID, want := range people {
		assert.Equal(t, want, b.names(ctx, t, userID))
	}
	assert.Equal(t, main, b.row(ctx, t, main.ID))
	assert.Empty(t, b.events.taken())

	// Both move to an address on the other domain, and the old ones stay on their accounts.
	for userID, address := range map[string]string{bob: "bob@acme-next.example", carol: "carol@acme-next.example"} {
		moved := b.address(ctx, t, userID, address)
		_, err := b.db.Exec(ctx, `UPDATE tenant_memberships SET identifier_id = $3 WHERE project_id = $1 AND user_id = $2`,
			main.ProjectID, userID, moved.ID)
		require.NoError(t, err)
	}
	taken, err := b.RemoveDomain(ctx, acme, main.ID)
	require.NoError(t, err)
	assert.Equal(t, 3, taken)
	assert.Equal(t, []string{
		"bob@acme.example domain " + alice, "carol@acme.example domain " + alice, "dave@acme.example domain " + alice,
	}, b.leaving.asked, "which tells each holder, and ends what hangs on the address")
	assert.Equal(t, []string{"bob@acme-next.example"}, b.names(ctx, t, bob))
	assert.Equal(t, []string{"carol@acme-next.example"}, b.names(ctx, t, carol))
	assert.Empty(t, b.names(ctx, t, dave))
	assert.NotEmpty(t, b.placeOf(ctx, t, acme, bob))
	assert.NotEmpty(t, b.placeOf(ctx, t, acme, carol))
	assert.Equal(t, []string{next.ID}, b.connections.signIns())
	assert.Equal(t, []string{
		domainsTold("domain.removed", main),
		domainsWrote(main, `{"action":"removed","domain":"acme.example","addresses_taken_back":3}`),
	}, b.events.taken())
	listed, err := b.ListDomains(ctx, acme)
	require.NoError(t, err)
	assert.Equal(t, []identity.Domain{next}, listed)

	t.Run("sent again", func(t *testing.T) {
		again, err := b.RemoveDomain(ctx, acme, main.ID)
		require.NoError(t, err)
		assert.Equal(t, taken, again)
		assert.Empty(t, b.events.taken())
		assert.Len(t, b.leaving.asked, 3)
	})
	t.Run("one the company never had", func(t *testing.T) {
		theirs := b.has(ctx, t, beta, "beta.example", domainVerified)
		for _, id := range []string{"nothing", theirs.ID} {
			_, err := b.RemoveDomain(ctx, acme, id)
			domainsRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown)
		}
		assert.Equal(t, theirs, b.row(ctx, t, theirs.ID))
	})
	t.Run("the next company finds nobody on it", func(t *testing.T) {
		added, err := b.AddDomain(ctx, beta, "acme.example", "")
		require.NoError(t, err)
		b.publishes(added.Domain)
		b.events.taken()
		verified, err := b.CheckDomain(ctx, added.Domain.ID)
		require.NoError(t, err)
		assert.Equal(t, domainVerified, verified.Status)
		assert.Contains(t, b.events.taken(), domainsWrote(verified, `{"action":"verified","domain":"acme.example"}`))
		_, holder, err := b.lookedFor(ctx, "dave@acme.example")
		require.NoError(t, err)
		assert.Empty(t, holder)
	})
	t.Run("one that others stand for", func(t *testing.T) {
		old := b.has(ctx, t, acme, "acme-old.example", domainVerified, domainsAliasOf(next))
		erin := b.account(ctx, t, "erin")
		by := b.address(ctx, t, erin, "erin@acme-old.example", domainsKept("erin@acme-next.example"))
		b.place(ctx, t, acme, by, identity.RoleMember, identity.PlaceActive)
		_, err := b.RemoveDomain(ctx, acme, next.ID)
		domainsRefused(t, err, connect.CodeFailedPrecondition, refusal.DomainInUse)
		assert.Equal(t, next.ID, b.row(ctx, t, old.ID).AliasOfDomainID, "refused, nothing of it ended")

		_, err = b.db.Exec(ctx, `DELETE FROM tenant_memberships WHERE project_id = $1 AND user_id IN ($2, $3)`,
			next.ProjectID, bob, carol)
		require.NoError(t, err)
		taken, err := b.RemoveDomain(ctx, acme, next.ID)
		require.NoError(t, err)
		assert.Equal(t, 2, taken)
		assert.Empty(t, b.row(ctx, t, old.ID).AliasOfDomainID, "what stood for it stands for itself")
		assert.Equal(t, []string{"erin@acme-old.example"}, b.names(ctx, t, erin))
		assert.Equal(t, "member active "+by.ID, b.placeOf(ctx, t, acme, erin))
	})
}
