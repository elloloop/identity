package session

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
)

// TestTheListOfPlacesTellsTheTruth has the list say of each company what trying to enter it then does.
func TestTheListOfPlacesTellsTheTruth(t *testing.T) {
	t.Parallel()
	var reads opensReads
	b, ctx := newOpensBench(t, reads.watch)
	alice, tenants, told := b.street(ctx, t)
	bob := b.person(ctx, t, "bob")
	b.place(ctx, t, identity.TenantMembership{
		TenantID: tenants["Beta"], UserID: bob.id, IdentifierID: b.address(ctx, t, bob.id, "bob@beta.example"),
	})
	sid := b.session(ctx, t, alice.id, opensCode(alice.home))
	calls := b.calls(ctx, alice.id, sid)

	places, steps, err := b.Mine(calls)
	require.NoError(t, err)
	require.Equal(t, told, places)
	assert.Empty(t, steps)
	assert.Len(t, places, 7, "the one that is suspended itself is on nobody's list")

	byName := map[string]identity.Place{"Hill": {Door: door.NotAMember}}
	for _, place := range places {
		byName[place.Name] = place
	}
	unnamed := func(name string) identity.Place {
		place := byName[name]
		place.TenantID, place.Name, place.Domain = "", "", ""
		return place
	}
	assert.Equal(t, unnamed("Elm"), unnamed("Fern"), "an address that was taken back reads the same before its place is paused")

	let := 0
	for name, tenantID := range tenants {
		place := byName[name]
		token, err := b.Enter(calls, sid, tenantID)
		if place.Door == "" {
			require.NoError(t, err, name)
			assert.Equal(t, tenantID, token.TenantID, name)
			let++
			continue
		}
		var shut *NotEntered
		require.ErrorAs(t, err, &shut, name)
		assert.Equal(t, place.Door, shut.Door, name)
		if place.Door == door.MoreProofNeeded {
			assert.Equal(t, place.Steps, shut.Steps, name)
		} else {
			assert.Empty(t, shut.Steps, name+": the word says it all")
		}
		assert.Empty(t, token, name)
	}
	assert.Equal(t, 1, let, "Acme alone")

	places, _, err = b.Mine(calls)
	require.NoError(t, err)
	assert.Equal(t, opensStart, places[0].LastEnteredAtMs, "and the list says when she was last in")
	for _, place := range places[1:] {
		assert.Zero(t, place.LastEnteredAtMs, place.Name)
	}

	places, own, err := b.Places(ctx, b.session(ctx, t, alice.id, opensCode(alice.work)))
	require.NoError(t, err)
	require.Len(t, places, 1, "Acme's code tells of Acme alone")
	assert.Equal(t, alice.acme, places[0].TenantID)
	assert.Equal(t, identity.Missing{{{Way: identity.WayEmailCode, IdentifierID: alice.home}}}, own)

	bobs := b.session(ctx, t, bob.id, opensCode(bob.home))
	one := reads.during(func() {
		places, _, err = b.Places(ctx, bobs)
	})
	require.NoError(t, err)
	require.Len(t, places, 1)
	many := reads.during(func() {
		places, _, err = b.Places(ctx, sid)
	})
	require.NoError(t, err)
	require.Len(t, places, 7)
	assert.Positive(t, one)
	assert.Equal(t, one, many, "a list of many costs no more reads than a list of one")
}
