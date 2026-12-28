package apps

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

func TestStatuses(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	wiki, _ := b.own(t)
	reports, _ := b.own(t, ownersNamed("Reports"))
	alice, bob := b.person(t, "alice@example.com"), b.person(t, "bob@example.com")
	b.inside(t, wiki, alice)
	b.inside(t, wiki, alice, ownersFrom("another session of alice"))
	b.inside(t, wiki, bob, ownersUntil(ownersNow))
	ended := b.inside(t, reports, bob)
	_, err := b.d.Openings.EndOne(b.ctx, ended.ID, EndedSignedOut, ownersNow)
	require.NoError(t, err)
	wiki.App.LastAskedAtMs, wiki.App.TellingFailsSinceMs = ownersNow-ownersHour, ownersNow-ownersMinute

	apps, err := b.statuses(b.ctx, []Registered{reports, wiki})
	require.NoError(t, err)
	assert.Equal(t, []Listed{
		{Registered: reports},
		{Registered: wiki, Inside: 2, ClosesBy: ClosesAsks, TellingFailsSinceMs: ownersNow - ownersMinute},
	}, apps, "in the order they were given, and without a session whose time is over")

	apps, err = b.statuses(b.ctx, nil)
	require.NoError(t, err)
	assert.Empty(t, apps)

	one, err := b.statusOf(b.ctx, wiki)
	require.NoError(t, err)
	assert.Equal(t, int32(2), one.Inside)
}

func TestClosesBy(t *testing.T) {
	t.Parallel()
	const lately, before = ownersNow - ownersHour, ownersNow - ownersDay - 1
	for name, tt := range map[string]struct {
		app  identity.App
		want string
	}{
		"it took a word":                           {identity.App{LastToldAtMs: lately}, ClosesTold},
		"a day ago to the millisecond":             {identity.App{LastToldAtMs: ownersNow - ownersDay}, ClosesTold},
		"it asked":                                 {identity.App{LastAskedAtMs: lately}, ClosesAsks},
		"it renewed":                               {identity.App{LastRenewedAtMs: lately}, ClosesRenews},
		"it took a word yesterday morning":         {identity.App{LastToldAtMs: before}, ""},
		"it did all of it, longer ago than a day":  {identity.App{LastToldAtMs: before, LastAskedAtMs: before, LastRenewedAtMs: before}, ""},
		"it took a word, and takes none since":     {identity.App{LastToldAtMs: lately, TellingFailsSinceMs: lately + 1}, ""},
		"it takes no word, but asks":               {identity.App{LastToldAtMs: lately, TellingFailsSinceMs: lately, LastAskedAtMs: lately}, ClosesAsks},
		"it took a word and asked":                 {identity.App{LastToldAtMs: lately, LastAskedAtMs: ownersNow}, ClosesTold},
		"it asked and renewed":                     {identity.App{LastAskedAtMs: lately, LastRenewedAtMs: ownersNow}, ClosesAsks},
		"nobody opened it yet":                     {identity.App{}, ""},
		"it is set to be told, and never was once": {identity.App{SignOutURL: ownersEnds}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, closesBy(tt.app, ownersNow))
		})
	}
}
