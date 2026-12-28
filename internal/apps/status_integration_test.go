package apps

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

func TestHowEachAppIsSeenToClose(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	b.ways(func(w *identity.ProjectWays) { w.TenantApps = 4 })
	acme, alice := b.company(t, "acme"), b.person(t, "alice@example.com")
	b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
	apps := make(map[string]Registered)
	enter := func(names ...string) {
		for _, name := range names {
			b.inside(t, apps[name], alice, ownersUntil(b.now()+12*ownersHour))
		}
	}
	leave := func() {
		_, err := b.End(b.ctx, identity.Which{ProjectID: b.project(), UserID: alice.id}, EndedLeft)
		require.NoError(t, err)
	}
	closes := func() map[string]string {
		listed, err := b.TenantApps(b.ctx, acme)
		require.NoError(t, err)
		by := make(map[string]string, len(listed))
		for _, app := range listed {
			by[app.Client.Name] = app.ClosesBy
			assert.Equal(t, int32(1), app.Inside, app.Client.Name)
		}
		return by
	}
	blind := func() int {
		n, err := b.d.Apps.Blind(b.ctx, b.now()-ownersDay)
		require.NoError(t, err)
		return n
	}

	names := []string{"Asks", "Nothing", "Renews", "Told"}
	for _, name := range names {
		apps[name], _ = b.ofCompany(t, acme, ownersNamed(name))
	}
	enter(names...)
	for name, what := range map[string]string{"Told": store.SeenTold, "Asks": store.SeenAsking, "Renews": store.SeenRenewing} {
		require.NoError(t, b.d.Apps.Saw(b.ctx, apps[name].Client.ID, what, b.now()))
	}
	b.clock.Add(ownersHour)
	assert.Equal(t, map[string]string{"Told": ClosesTold, "Asks": ClosesAsks, "Renews": ClosesRenews, "Nothing": ""}, closes())

	leave()
	enter(names...)
	b.clock.Add(ownersHour)
	leave()
	b.clock.Add(ownersDay - ownersHour)
	enter(names...)
	assert.Equal(t, map[string]string{"Told": "", "Asks": "", "Renews": "", "Nothing": ""}, closes(), "a day and an hour later")
	assert.Equal(t, 4, blind(), "none of them was seen to learn anything")

	told := apps["Told"].Client.ID
	require.NoError(t, b.d.Apps.Saw(b.ctx, told, store.SeenTold, b.now()))
	assert.Equal(t, ClosesTold, closes()["Told"])
	b.clock.Add(ownersMinute)
	fails := b.now()
	require.NoError(t, b.d.Apps.TellingFailed(b.ctx, told, fails))
	b.clock.Add(ownersMinute)
	require.NoError(t, b.d.Apps.TellingFailed(b.ctx, told, b.now()))
	assert.Empty(t, closes()["Told"], "it takes no word any more")
	listed, err := b.TenantApps(b.ctx, acme)
	require.NoError(t, err)
	for _, app := range listed {
		if app.Client.ID == told {
			assert.Equal(t, fails, app.TellingFailsSinceMs, "since the first that failed")
		} else {
			assert.Zero(t, app.TellingFailsSinceMs)
		}
	}

	b.clock.Add(12 * ownersHour)
	listed, err = b.TenantApps(b.ctx, acme)
	require.NoError(t, err)
	for _, app := range listed {
		assert.Zero(t, app.Inside, "whoever ran out is not inside")
	}
}
