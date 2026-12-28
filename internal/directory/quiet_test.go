package directory

import (
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store/storetest"
)

// How long ago something happened in these tests.
const (
	quietHour = int64(60 * 60 * 1000)
	quietDay  = 24 * quietHour
)

func TestSweepAsked(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	removed := func(address string, atMs int64) string {
		row := w.sends(ctx, t, w.acme, address, func(row *identity.DirectoryHuman) { row.AskedAtMs = atMs })
		gone, err := w.people.Remove(ctx, row, atMs)
		require.NoError(t, err)
		require.True(t, gone)
		return row.ID
	}
	removed("alice@acme.example", leavingNow-leavingHoldMs-1)
	removed("bob@acme.example", leavingNow-2*leavingHoldMs)
	within := removed("carol@acme.example", leavingNow-leavingHoldMs)
	waits := w.sends(ctx, t, w.acme, "dan@acme.example", leavingWaits(waitsForDelete), func(row *identity.DirectoryHuman) { row.AskedAtMs = 1 })
	left := func() []string {
		var ids []string
		require.NoError(t, w.db.QueryRow(ctx, `
			SELECT array_agg(id) FROM directory_people WHERE project_id = $1`, waits.ProjectID).Scan(&ids))
		return ids
	}

	forgotten, err := w.SweepAsked(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, forgotten)
	assert.ElementsMatch(t, []string{within, waits.ID}, left())

	forgotten, err = w.SweepAsked(ctx)
	require.NoError(t, err)
	assert.Zero(t, forgotten)

	w.clock.Add(1)
	forgotten, err = w.SweepAsked(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, forgotten, "its time is over now")
	assert.Equal(t, waits, w.humanNow(ctx, t, waits.ID), "whoever waits is never touched")
}

func TestSweepQuiet(t *testing.T) {
	t.Parallel()

	t.Run("whom it counts", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		// directory adds a company whose directory got its token and last called this long ago, never where that is 0.
		directory := func(name string, tokenAgo, heardAgo int64) string {
			id := w.addCompany(ctx, t, name)
			_, digest := newToken(companyTokenPrefix)
			require.NoError(t, w.tokens.Rotate(ctx, id, digest, leavingAdmin, leavingNow-tokenAgo, 0))
			if heardAgo > 0 {
				require.NoError(t, w.tokens.Heard(ctx, id, leavingNow-heardAgo, 0))
			}
			return id
		}
		for _, id := range []string{w.acme, w.beta} {
			_, err := w.tokens.End(ctx, id)
			require.NoError(t, err)
		}
		found, err := w.SweepQuiet(ctx)
		require.NoError(t, err)
		assert.Zero(t, found, "one that was taken away has nothing to say")
		assert.Empty(t, w.logged("directories_quiet"), "none writes no line")

		directory("heard an hour ago", 5*quietDay, quietHour)
		heard := directory("heard two days ago", 5*quietDay, 2*quietDay)
		directory("a token from an hour ago", quietHour, 0)
		never := directory("a token from three days ago", 3*quietDay, 0)
		directory("heard a day ago to the moment", 5*quietDay, quietDay)
		found, err = w.SweepQuiet(ctx)
		require.NoError(t, err)
		assert.Equal(t, 2, found)
		lines := w.logged("directories_quiet")
		require.Len(t, lines, 1)
		assert.Equal(t, identity.ProjectOf(ctx).ID, lines[0]["project_id"])
		assert.EqualValues(t, 2, lines[0]["count"])
		assert.Equal(t, []any{never, heard}, lines[0]["tenant_ids"], "the longest quiet first")
	})

	t.Run("more than one line names", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ids := []string{w.acme, w.beta}
		for i := range quietNamed + 1 {
			ids = append(ids, w.addCompany(ctx, t, "Company "+strconv.Itoa(i)))
		}
		slices.Sort(ids) // They are quiet for as long as each other.
		found, err := w.SweepQuiet(ctx)
		require.NoError(t, err)
		assert.Equal(t, quietNamed+3, found)
		lines := w.logged("directories_quiet")
		require.Len(t, lines, 1)
		assert.EqualValues(t, quietNamed+3, lines[0]["count"])
		named := make([]any, quietNamed)
		for i := range named {
			named[i] = ids[i]
		}
		assert.Equal(t, named, lines[0]["tenant_ids"])
	})
}

func TestSweepsWithoutAStore(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	w, ctx := newLeaving(t, cut.Into)
	cut.When(func(string) storetest.Fate { return storetest.Lost })
	defer cut.When(nil)
	_, err := w.SweepAsked(ctx)
	require.Error(t, err)
	_, err = w.SweepQuiet(ctx)
	require.Error(t, err)
	assert.Empty(t, w.logged("directories_quiet"))
}
