package apps

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestACompanyAddsItsOwnApps(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	b.ways(func(w *identity.ProjectWays) { w.TenantApps = 2 })
	acme, beta := b.company(t, "acme"), b.company(t, "beta")
	alice, bob := b.person(t, "alice@example.com"), b.person(t, "bob@example.com")
	b.joins(t, alice, acme, identity.RoleAdmin, "alice@acme.example")
	b.joins(t, bob, beta, identity.RoleAdmin, "bob@beta.example")
	ofAcme, ofBeta := b.as(alice, "SetTenantApp"), b.as(bob, "SetTenantApp")

	first := ownersAsked(ownersNew(acme, ownersForGroup(b.group(t, acme, "on call", alice))), "first")
	wiki, secret, err := b.SetTenantApp(ofAcme, first)
	require.NoError(t, err)
	assert.True(t, b.passes(t, wiki.Client.ID, secret))
	assert.True(t, ownersOpens(t, b, wiki.Registered, alice), "it opens for the group")
	one := b.kept(t)
	repeated, none, err := b.SetTenantApp(ofAcme, first)
	require.NoError(t, err)
	assert.Equal(t, wiki, repeated)
	assert.Empty(t, none)
	assert.Equal(t, one, b.kept(t), "one row, and one line of the audit list")

	said := make(map[string]bool)
	for _, group := range []string{b.group(t, beta, "crew"), identity.NewID(), b.group(t, "", "staff")} {
		_, _, err := b.SetTenantApp(ofAcme, ownersNew(acme, ownersForGroup(group)))
		said[ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppLineInvalid).Say] = true
	}
	assert.Len(t, said, 1, "nobody learns which groups there are elsewhere")
	assert.Equal(t, one, b.kept(t))

	runbooks, _, err := b.SetTenantApp(ofAcme, ownersNew(acme, ownersNamed("Runbooks")))
	require.NoError(t, err)
	full := b.kept(t)
	more := func() error {
		_, _, err := b.SetTenantApp(ofAcme, ownersNew(acme, ownersNamed("Reports")))
		return err
	}
	assert.Equal(t, 2, ownersFailed(t, ownersAtOnce(more, more), connect.CodeFailedPrecondition, refusal.AppsTooMany))
	assert.Equal(t, full, b.kept(t))

	theirs, err := b.TenantApps(ofBeta, beta)
	require.NoError(t, err)
	assert.Empty(t, theirs)
	taken := ownersNext(wiki.Registered, 1, ownersNamed("Taken"))
	taken.TenantID = beta
	_, _, err = b.SetTenantApp(ofBeta, taken)
	ownersRefused(t, err, connect.CodeNotFound, refusal.AppUnknown)
	ownersRefused(t, b.RemoveTenantApp(ofBeta, beta, wiki.Client.ID), connect.CodeNotFound, refusal.AppUnknown)
	assert.Equal(t, wiki.Registered, b.stands(t, wiki.Client.ID))

	projects, err := b.ListClients(b.ctx, "", "", 0)
	require.NoError(t, err)
	assert.Empty(t, projects, "the project's own list has no app of a company")
	_, err = b.GetClient(b.ctx, "", wiki.Client.ID)
	ownersRefused(t, err, connect.CodeNotFound, refusal.AppUnknown)

	b.ways(func(w *identity.ProjectWays) { w.TenantApps = 0 })
	ofAcme = b.as(alice, "SetTenantApp")
	_, _, err = b.SetTenantApp(ofAcme, ownersNew(acme, ownersNamed("Reports")))
	ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.AppsNotTaken)
	changed, _, err := b.SetTenantApp(ofAcme, ownersNext(runbooks.Registered, 1, ownersNamed("Handbook")))
	require.NoError(t, err, "the ones that are there go on")
	apps, err := b.TenantApps(ofAcme, acme)
	require.NoError(t, err)
	assert.Equal(t, []Listed{changed, wiki}, apps)
	assert.True(t, b.passes(t, wiki.Client.ID, secret))
}
