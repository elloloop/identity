package tenant

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestACompanySeesItsAddresses has everybody whom Acme may find on its domain, and somebody more while it reads.
func TestACompanySeesItsAddresses(t *testing.T) {
	t.Parallel()
	b, ctx := newAddressesBench(t)
	_, acme, _ := b.acme(ctx, t)
	domains, err := b.d.Domains.Of(ctx, acme)
	require.NoError(t, err)
	b.verified(ctx, t, acme, "acme-old.example", domainsAliasOf(domains[0]))

	before := addressesProvedAt(ruleNow - 40*ruleDay)
	bob := b.human(ctx, t, "bob", "bob@example.com")
	b.joins(ctx, t, acme, bob, identity.RoleMember)
	b.address(ctx, t, bob, "bob@acme.example", before)
	carol := b.human(ctx, t, "carol", "carol@example.com")
	b.joins(ctx, t, acme, carol, identity.RoleGuest)
	b.address(ctx, t, carol, "carol@acme-old.example", func(row *identity.Identifier) { row.Value = "carol@acme.example" })
	b.human(ctx, t, "dave", "dave@acme.example")
	erin := b.belongs(ctx, t, acme, "erin", identity.RoleMember)
	b.made(ctx, t, acme, erin)
	b.attaches(ctx, t, acme, erin, identity.KindPhone, "+15550142")
	fay := b.belongs(ctx, t, acme, "fay", identity.RoleMember)
	b.made(ctx, t, acme, fay)
	b.asks(ctx, t, acme, b.address(ctx, t, fay, "fay@example.com"), ruleNow-1000)

	page := func(cursor string) ([]Address, string) {
		t.Helper()
		rows, next, err := b.ListAddresses(ctx, acme, cursor, 2)
		require.NoError(t, err)
		return rows, next
	}
	rows, next := page("")
	greta := b.human(ctx, t, "greta", "greta@example.com")
	b.address(ctx, t, greta, "alice.a@acme.example", before)
	b.address(ctx, t, greta, "greta@acme.example", before)
	for next != "" {
		var more []Address
		more, next = page(next)
		rows = append(rows, more...)
	}
	require.Equal(t, []string{
		"alice@acme.example alice member", "bob@acme.example bob before", "carol@acme-old.example carol",
		"dave@acme.example dave", "erin@acme.example erin made member", "fay@acme.example fay made member",
		"greta@acme.example greta before",
	}, addressesSaid(ctx, rows), "whoever came in behind the page is on the next reading, and nobody is missed or there twice")

	for i, also := range []string{
		"alice@acme-old.example", "bob@acme-old.example", "carol@acme.example", "dave@acme-old.example",
		"erin@acme-old.example", "fay@acme-old.example", "greta@acme-old.example",
	} {
		assert.Equal(t, []string{also}, rows[i].Also)
	}
	assert.Equal(t, "carol@acme.example", rows[2].Value, "one that was typed on the alias is listed by its main name")
	for i, row := range rows {
		if i != 4 {
			assert.Empty(t, row.Attached, row.Address)
		}
		if i != 5 {
			assert.Empty(t, row.Asks, row.Address)
		}
	}
	require.Len(t, rows[4].Attached, 1)
	assert.Equal(t, "+15550142", rows[4].Attached[0].Value)
	require.Len(t, rows[5].Asks, 1)
	assert.Equal(t, "fay@example.com", rows[5].Asks[0].Address)
	stranger := rows[6]
	assert.False(t, stranger.Member || stranger.MadeByTenant, "whoever is neither is named to nobody")
	assert.Empty(t, stranger.PlaceStatus)

	beta := b.company(ctx, t, "beta", "beta.example")
	theirs, next, err := b.ListAddresses(ctx, beta, "", 0)
	require.NoError(t, err)
	assert.Empty(t, theirs)
	assert.Empty(t, next)
}

// opens returns whose account an address opens, and nobody where it is only offered.
func (b *addressesBench) opens(ctx context.Context, t *testing.T, address string) string {
	t.Helper()
	name, err := b.accounts.Typed(ctx, identity.KindEmail, address)
	require.NoError(t, err)
	holder, err := b.accounts.Holder(ctx, name)
	require.NoError(t, err)
	if holder == nil || holder.State != identity.IdentifierActive || holder.Use != identity.ForSignIn {
		return ""
	}
	return holder.UserID
}

// TestFayGivesOutAddresses has a small company add a domain after its people came by other addresses.
func TestFayGivesOutAddresses(t *testing.T) {
	t.Parallel()
	b, ctx := newAddressesBench(t)
	ltd := b.company(ctx, t, "ltd")
	fay := b.human(ctx, t, "fay", "fay@example.com")
	b.joins(ctx, t, ltd, fay, identity.RoleOwner)
	bob, carol := b.human(ctx, t, "bob", "bob@example.com"), b.human(ctx, t, "carol", "carol@example.com")
	b.joins(ctx, t, ltd, bob, identity.RoleMember)
	b.joins(ctx, t, ltd, carol, identity.RoleAdmin)
	b.verified(ctx, t, ltd, "fay.example")
	b.verified(ctx, t, ltd, "soon.example", func(row *identity.Domain) { row.Status, row.VerifiedAtMs = domainPending, 0 })
	byFay := ruleBy(ctx, fay)
	yes := true
	take := account.Changes{Accept: &yes}

	for _, who := range []struct {
		person    ruleHuman
		old, new  string
		movePlace bool
		hangsOn   string
	}{
		{bob, "bob@example.com", "bob@fay.example", false, "bob@example.com"},
		{carol, "carol@example.com", "carol@fay.example", true, "carol@fay.example"},
	} {
		given, err := b.GiveAddress(byFay, ltd, who.person.ID, who.new, who.movePlace)
		require.NoError(t, err)
		assert.Equal(t, identity.IdentifierOffered, given.State)
		assert.Equal(t, who.old, b.hangsOn(ctx, t, ltd, who.person), "the place is as it was")
		assert.Empty(t, b.opens(ctx, t, who.new), "it signs in nobody until they take it")
		told, wrote := b.events.taken()
		assert.Equal(t, []identity.Event{{Type: "address.offered", TenantID: ltd, UserID: who.person.ID, Address: who.new}}, told)
		assert.Equal(t, []ruleWrote{{"address_given", ltd, fay.ID, who.person.ID, `{"at_once":false}`}}, wrote)

		again, err := b.GiveAddress(byFay, ltd, who.person.ID, who.new, who.movePlace)
		require.NoError(t, err)
		assert.Equal(t, given, again)
		b.quiet(t)

		require.NoError(t, b.accounts.UpdateIdentifier(ruleBy(ctx, who.person), given.ID, take))
		assert.Equal(t, who.person.ID, b.opens(ctx, t, who.new))
		assert.Equal(t, who.person.ID, b.opens(ctx, t, who.old), "their old one goes on")
		assert.Equal(t, who.hangsOn, b.hangsOn(ctx, t, ltd, who.person))
		b.events.taken()
		b.teller.taken()

		taken, err := b.GiveAddress(byFay, ltd, who.person.ID, who.new, who.movePlace)
		require.NoError(t, err)
		assert.Equal(t, identity.IdentifierActive, taken.State, "one that they took is not offered again")
		assert.False(t, taken.FromBefore)
		b.quiet(t)
	}

	erin := b.human(ctx, t, "erin", "erin@fay.example")
	b.joins(ctx, t, ltd, erin, identity.RoleMember)
	b.made(ctx, t, ltd, erin)
	given, err := b.GiveAddress(byFay, ltd, erin.ID, "sales@fay.example", false)
	require.NoError(t, err)
	assert.Equal(t, "sales@fay.example erin made", addressesSays(ctx, given))
	assert.Equal(t, erin.ID, b.opens(ctx, t, "sales@fay.example"))
	told, _ := b.events.taken()
	assert.Equal(t, []identity.Event{{Type: "address.given", TenantID: ltd, UserID: erin.ID, Address: "sales@fay.example"}}, told)

	greta := b.human(ctx, t, "greta", "greta@example.com")
	before := b.rows(ctx, t)
	for name, test := range map[string]struct {
		userID, typed string
		code          connect.Code
		reason        refusal.Reason
	}{
		"one a colleague has":            {bob.ID, "carol@fay.example", connect.CodeAlreadyExists, refusal.AddressHeld},
		"one on another domain":          {bob.ID, "bob@acme.example", connect.CodeFailedPrecondition, refusal.AddressNotOurs},
		"one on a domain that waits":     {bob.ID, "bob@soon.example", connect.CodeFailedPrecondition, refusal.AddressNotOurs},
		"to somebody who is not of them": {greta.ID, "greta@fay.example", connect.CodeNotFound, refusal.AddressTargetUnknown},
	} {
		_, err := b.GiveAddress(byFay, ltd, test.userID, test.typed, false)
		makingRefused(t, err, test.code, test.reason)
		assert.Equal(t, before, b.rows(ctx, t), name)
		b.quiet(t)
	}

	// Who may give one to whom is asked before the call begins.
	asked := identity.Asks["GiveAddress"]
	assert.True(t, asked.Over)
	assert.Equal(t, "people", asked.Duty)
	assert.False(t, gate.StandsOver(identity.RoleAdmin, []string{asked.Duty}, identity.RoleOwner, nil))
	assert.True(t, gate.StandsOver(identity.RoleOwner, nil, identity.RoleAdmin, []string{asked.Duty}))
}
