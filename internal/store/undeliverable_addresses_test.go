package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	undeliverableNow = int64(1_800_000_000_000)
	undeliverableDay = int64(24 * time.Hour / time.Millisecond)
)

// undeliverableRow is one report that mail to Alice came back, at undeliverableNow, changed by change.
func undeliverableRow(ctx context.Context, change ...func(*identity.Undeliverable)) identity.Undeliverable {
	row := identity.Undeliverable{
		ProjectID: identity.ProjectOf(ctx).ID, ToDigest: []byte("digest of alice"), Domain: "acme.example", Reason: "bounced",
		Times: 1, UntilMs: undeliverableNow + undeliverableDay, Detail: "550 5.1.1 no such user", UpdatedAtMs: undeliverableNow,
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

func undeliverableTo(digest string) func(*identity.Undeliverable) {
	return func(row *identity.Undeliverable) { row.ToDigest = []byte(digest) }
}

func undeliverableAt(atMs int64) func(*identity.Undeliverable) {
	return func(row *identity.Undeliverable) { row.UpdatedAtMs = atMs }
}

// undeliverableUnwanted makes a report one that the reader marked the message as unwanted.
func undeliverableUnwanted(row *identity.Undeliverable) { row.Reason, row.UntilMs = "complained", 0 }

func undeliverablePut(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.Undeliverable) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "undeliverable_addresses", rows...))
}

// undeliverableRows returns what the project of ctx has in the table, by digest.
func undeliverableRows(ctx context.Context, t *testing.T, db *store.DB) []identity.Undeliverable {
	t.Helper()
	rows, err := store.All[identity.Undeliverable](ctx, db, `
		SELECT `+store.Columns[identity.Undeliverable]()+`
		FROM undeliverable_addresses WHERE project_id = $1 ORDER BY to_digest`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return rows
}

func TestUndeliverableAddressesOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	alice := undeliverableRow(ctx)
	before := undeliverableRow(ctx, undeliverableTo("alice by the key from before"), undeliverableAt(undeliverableNow-1))
	undeliverablePut(ctx, t, db, alice, before)
	undeliverablePut(elsewhere, t, db, undeliverableRow(elsewhere, undeliverableTo("digest of erin")))

	for name, tc := range map[string]struct {
		digests [][]byte
		want    *identity.Undeliverable
	}{
		"nothing is known":                  {[][]byte{[]byte("digest of dave")}, nil},
		"one":                               {[][]byte{alice.ToDigest}, &alice},
		"kept under the key from before":    {[][]byte{[]byte("alice by a new key"), before.ToDigest}, &before},
		"under both keys the newer":         {[][]byte{before.ToDigest, alice.ToDigest}, &alice},
		"no digests":                        {nil, nil},
		"another project's is not returned": {[][]byte{[]byte("digest of erin")}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := store.NewUndeliverableAddresses(db).Of(ctx, identity.ProjectOf(ctx).ID, tc.digests)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestUndeliverableAddressesMark(t *testing.T) {
	t.Parallel()
	const now, day = undeliverableNow, undeliverableDay

	// Each step is one report, in the order they come.
	type step struct {
		atMs    int64
		reason  string
		times   int32
		untilMs int64
	}
	for name, steps := range map[string][]step{
		"a day, a day, and 30 days from the third": {
			{now, "bounced", 1, now + day},
			{now + day, "bounced", 2, now + 2*day},
			{now + 2*day, "bounced", 3, now + 32*day},
			{now + 3*day, "bounced", 4, now + 33*day},
		},
		"after 31 quiet days it starts at one": {
			{now, "bounced", 1, now + day},
			{now + day, "bounced", 2, now + 2*day},
			{now + 32*day, "bounced", 1, now + 33*day},
		},
		"after exactly 30 days too": {
			{now, "bounced", 1, now + day},
			{now + 30*day, "bounced", 1, now + 31*day},
		},
		"a millisecond less counts": {
			{now, "bounced", 1, now + day},
			{now + 30*day - 1, "bounced", 2, now + 31*day - 1},
		},
		"a complaint has no time": {
			{now, "complained", 1, 0},
			{now + 1, "complained", 2, 0},
		},
		"a bounce after a complaint takes its place": {
			{now, "complained", 1, 0},
			{now + 1, "bounced", 2, now + 1 + day},
			{now + 2, "bounced", 3, now + 2 + 30*day},
		},
		"a complaint after bounces takes theirs": {
			{now, "bounced", 1, now + day},
			{now + 1, "complained", 2, 0},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			for i, s := range steps {
				want := undeliverableRow(ctx, undeliverableAt(s.atMs), func(row *identity.Undeliverable) {
					row.Reason, row.Times, row.UntilMs = s.reason, s.times, s.untilMs
				})
				got, err := store.NewUndeliverableAddresses(db).Mark(ctx, undeliverableRow(ctx, undeliverableAt(s.atMs),
					func(row *identity.Undeliverable) { row.Reason, row.Times, row.UntilMs = s.reason, 99, 1 }))
				require.NoError(t, err)
				assert.Equal(t, want, got, "report %d", i+1)
				assert.Equal(t, []identity.Undeliverable{want}, undeliverableRows(ctx, t, db), "report %d", i+1)
			}
		})
	}

	t.Run("the last report's domain and detail are kept", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		addresses := store.NewUndeliverableAddresses(db)
		_, err := addresses.Mark(ctx, undeliverableRow(ctx))
		require.NoError(t, err)
		_, err = addresses.Mark(ctx, undeliverableRow(ctx, undeliverableAt(now+1), func(row *identity.Undeliverable) {
			row.Domain, row.Detail = "mail.acme.example", "552 5.2.2 mailbox full"
		}))
		require.NoError(t, err)
		rows := undeliverableRows(ctx, t, db)
		require.Len(t, rows, 1)
		assert.Equal(t, "mail.acme.example", rows[0].Domain)
		assert.Equal(t, "552 5.2.2 mailbox full", rows[0].Detail)
	})
	t.Run("two at the same moment count two", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t, sessionConns)
		mark := func(ctx context.Context) error {
			_, err := store.NewUndeliverableAddresses(db).Mark(ctx, undeliverableRow(ctx))
			return err
		}
		sessionAtOnce(ctx, t, db, mark, mark)
		rows := undeliverableRows(ctx, t, db)
		require.Len(t, rows, 1)
		assert.Equal(t, int32(2), rows[0].Times)
	})
	t.Run("the same address in another project is counted there", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		elsewhere := storetest.Project(t, db)
		undeliverablePut(elsewhere, t, db, undeliverableRow(elsewhere))
		got, err := store.NewUndeliverableAddresses(db).Mark(ctx, undeliverableRow(ctx))
		require.NoError(t, err)
		assert.Equal(t, int32(1), got.Times)
	})
	t.Run("a context with no project", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		_, err := store.NewUndeliverableAddresses(db).Mark(t.Context(), undeliverableRow(ctx))
		require.ErrorIs(t, err, store.ErrNoProject)
	})
}

func TestUndeliverableAddressesDeleteOld(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	const now, before = undeliverableNow, undeliverableNow - 30*undeliverableDay
	until := func(digest string, reportedMs, untilMs int64) identity.Undeliverable {
		return undeliverableRow(ctx, undeliverableTo(digest), undeliverableAt(reportedMs),
			func(row *identity.Undeliverable) { row.UntilMs = untilMs })
	}
	stay := []identity.Undeliverable{
		until("a reported at that moment", before, before+undeliverableDay),
		until("b ran out but recent", before+1, now-1),
		until("c not run out", before-1, now+1),
		undeliverableRow(ctx, undeliverableTo("d complaint"), undeliverableAt(1), undeliverableUnwanted),
	}
	undeliverablePut(ctx, t, db, append([]identity.Undeliverable{
		until("ran out and old", before-1, before), until("runs out now, and old", before-1, now),
	}, stay...)...)
	undeliverablePut(elsewhere, t, db, undeliverableRow(elsewhere, undeliverableAt(1),
		func(row *identity.Undeliverable) { row.UntilMs = 2 }))

	n, err := store.NewUndeliverableAddresses(db).DeleteOld(ctx, identity.ProjectOf(ctx).ID, before, now)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, stay, undeliverableRows(ctx, t, db))
	assert.Len(t, undeliverableRows(elsewhere, t, db), 1)
}
