package store_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// The keys of these tests are added at nonHumanKeysMade and run out at nonHumanKeysEnd. The tests ask at
// nonHumanKeysNow.
const (
	nonHumanKeysMade = 10
	nonHumanKeysNow  = 500
	nonHumanKeysEnd  = 1000
)

// nonHumanKeysWorld is a project with two people, two identities of Acme's own, one of Beta's and one of Alice's.
type nonHumanKeysWorld struct {
	keys             *store.NonHumanKeys
	db               *store.DB
	projectID        string
	alice, bob       string
	backup, payroll  string
	betas, alicesOwn string
}

func nonHumanKeysIn(ctx context.Context, t *testing.T, db *store.DB) nonHumanKeysWorld {
	t.Helper()
	storetest.Accounts(ctx, t, db, 2)
	alice := storetest.AccountID(ctx, 1)
	return nonHumanKeysWorld{
		keys: store.NewNonHumanKeys(db), db: db, projectID: identity.ProjectOf(ctx).ID,
		alice: alice, bob: storetest.AccountID(ctx, 2),
		backup: adminMachine(ctx, t, db, "backup", "", "acme"), payroll: adminMachine(ctx, t, db, "payroll", "", "acme"),
		betas: adminMachine(ctx, t, db, "beta", "", "beta"), alicesOwn: adminMachine(ctx, t, db, "alice", alice, ""),
	}
}

// key is a working key that somebody added to an identity. It is not written.
func (w nonHumanKeysWorld) key(id, identityID, adderID string) identity.NonHumanKey {
	return identity.NonHumanKey{
		ProjectID: w.projectID, ID: id, IdentityID: identityID, Name: "Night report", Algorithm: "es256",
		PublicKey: []byte("the public half of " + id), CreatedBy: adderID, FirstAddedBy: adderID, FirstAddedAtMs: nonHumanKeysMade,
		CreatedAtMs: nonHumanKeysMade, ExpiresAtMs: nonHumanKeysEnd,
	}
}

// ranOut is key as one that ran out at the very moment the tests ask at.
func (w nonHumanKeysWorld) ranOut(key identity.NonHumanKey) identity.NonHumanKey {
	key.ExpiresAtMs = nonHumanKeysNow
	return key
}

// revoked is key as somebody stopped it before.
func (w nonHumanKeysWorld) revoked(key identity.NonHumanKey, reason string, atMs int64) identity.NonHumanKey {
	key.RevokedAtMs, key.RevocationReason = atMs, reason
	return key
}

func (w nonHumanKeysWorld) write(ctx context.Context, t *testing.T, keys ...identity.NonHumanKey) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, w.db, "non_human_identity_keys", keys...))
}

// kept is every key of the project as the table has it, by id.
func (w nonHumanKeysWorld) kept(ctx context.Context, t *testing.T) map[string]identity.NonHumanKey {
	t.Helper()
	rows, err := store.All[identity.NonHumanKey](ctx, w.db, `
		SELECT `+store.Columns[identity.NonHumanKey]()+` FROM non_human_identity_keys WHERE project_id = $1`, w.projectID)
	require.NoError(t, err)
	kept := map[string]identity.NonHumanKey{}
	for _, row := range rows {
		kept[row.ID] = row
	}
	return kept
}

// nonHumanKeysRetired is a public key the project never takes again.
type nonHumanKeysRetired struct {
	PublicKey []byte `db:"public_key"`
	AtMs      int64  `db:"retired_at_ms"`
	Reason    string `db:"revocation_reason"`
}

func (w nonHumanKeysWorld) retired(ctx context.Context, t *testing.T) []nonHumanKeysRetired {
	t.Helper()
	rows, err := store.All[nonHumanKeysRetired](ctx, w.db, `
		SELECT public_key, retired_at_ms, revocation_reason FROM non_human_identity_retired_keys
		WHERE project_id = $1 ORDER BY public_key`, w.projectID)
	require.NoError(t, err)
	return rows
}

func nonHumanKeysIDs(keys []identity.NonHumanKey) []string {
	ids := make([]string, len(keys))
	for i, key := range keys {
		ids[i] = key.ID
	}
	return ids
}

func TestNonHumanKeysGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := nonHumanKeysIn(ctx, t, db)
	whole := w.key("whole", w.backup, w.alice)
	whole.Algorithm, whole.CreatedBy, whole.FirstAddedAtMs, whole.LastUsedAtMs = "eddsa", w.backup, 5, 20
	ranOut := w.ranOut(w.key("ran-out", w.backup, w.alice))
	revoked := w.revoked(w.key("revoked", w.backup, w.alice), "compromised", 30)
	w.write(ctx, t, whole, ranOut, revoked)

	elsewhere := storetest.Project(t, db)
	other := nonHumanKeysIn(elsewhere, t, db)
	namesake := other.key("whole", other.betas, other.bob)
	other.write(elsewhere, t, namesake)

	for name, test := range map[string]struct {
		ctx  context.Context
		id   string
		want *identity.NonHumanKey
	}{
		"every column":                     {ctx, "whole", &whole},
		"one that ran out reads as stored": {ctx, "ran-out", &ranOut},
		"a revoked one":                    {ctx, "revoked", &revoked},
		"none":                             {ctx, "nothing", nil},
		"the same id in another project":   {elsewhere, "whole", &namesake},
		"one of another project":           {elsewhere, "revoked", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := w.keys.Get(test.ctx, identity.ProjectOf(test.ctx).ID, test.id)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestNonHumanKeysLock(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := nonHumanKeysIn(ctx, t, db)
	w.write(ctx, t, w.key("a", w.backup, w.alice), w.key("b", w.backup, w.alice))
	waits := func(t *testing.T, holders ...context.Context) {
		t.Helper()
		require.Eventually(t, func() bool {
			for _, holder := range holders {
				if adminWaits(holder, ctx, t, db) {
					return true
				}
			}
			return false
		}, 10*time.Second, 5*time.Millisecond)
	}

	t.Run("needs a transaction", func(t *testing.T) {
		_, err := w.keys.Lock(ctx, w.projectID, "a", true)
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})
	t.Run("none", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			for _, shared := range []bool{true, false} {
				got, err := w.keys.Lock(ctx, w.projectID, "nothing", shared)
				require.NoError(t, err)
				assert.Nil(t, got)
			}
			return nil
		}))
	})
	t.Run("two hold it at once, and a revocation waits for both", func(t *testing.T) {
		var revoking sync.WaitGroup
		require.NoError(t, db.InTx(ctx, func(first context.Context) error {
			got, err := w.keys.Lock(first, w.projectID, "a", true)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, w.key("a", w.backup, w.alice), *got)
			require.NoError(t, db.InTx(ctx, func(second context.Context) error {
				_, err := w.keys.Lock(second, w.projectID, "a", true)
				require.NoError(t, err)
				revoking.Go(func() {
					stopped, err := w.keys.Revoke(ctx, w.projectID, w.backup, "a", "revoked", nonHumanKeysNow)
					assert.NoError(t, err)
					assert.True(t, stopped)
				})
				waits(t, first, second)
				return nil
			}))
			waits(t, first)
			assert.Zero(t, w.kept(ctx, t)["a"].RevokedAtMs, "it is still held")
			return nil
		}))
		revoking.Wait()
		assert.EqualValues(t, nonHumanKeysNow, w.kept(ctx, t)["a"].RevokedAtMs)
	})
	for name, shared := range map[string]bool{"shared": true, "alone": false} {
		t.Run("one revoked while somebody waited is read as revoked, "+name, func(t *testing.T) {
			id := "b"
			if !shared {
				id = "c"
				w.write(ctx, t, w.key(id, w.backup, w.alice))
			}
			var waiting sync.WaitGroup
			require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
				stopped, err := w.keys.Revoke(inside, w.projectID, w.backup, id, "revoked", nonHumanKeysNow)
				require.NoError(t, err)
				require.True(t, stopped)
				waiting.Go(func() {
					assert.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
						got, err := w.keys.Lock(ctx, w.projectID, id, shared)
						if assert.NotNil(t, got) {
							assert.EqualValues(t, nonHumanKeysNow, got.RevokedAtMs)
						}
						return err
					}))
				})
				waits(t, inside)
				return nil
			}))
			waiting.Wait()
		})
	}
}

func TestNonHumanKeysOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := nonHumanKeysIn(ctx, t, db)
	oldest := w.ranOut(w.key("z", w.backup, w.alice))
	middle := w.revoked(w.key("a", w.backup, w.bob), "revoked", 30)
	middle.CreatedAtMs = 20
	newest, sameMoment := w.key("c", w.backup, w.bob), w.key("b", w.backup, w.bob)
	newest.CreatedAtMs, sameMoment.CreatedAtMs = 40, 40
	w.write(ctx, t, oldest, newest, middle, sameMoment, w.key("elsewhere", w.payroll, w.alice))

	got, err := w.keys.Of(ctx, w.projectID, w.backup)
	require.NoError(t, err)
	assert.Equal(t, []identity.NonHumanKey{sameMoment, newest, middle, oldest}, got)

	got, err = w.keys.Of(ctx, w.projectID, w.betas)
	require.NoError(t, err)
	assert.Empty(t, got)

	elsewhere := storetest.Project(t, db)
	got, err = w.keys.Of(elsewhere, identity.ProjectOf(elsewhere).ID, w.backup)
	require.NoError(t, err)
	assert.Empty(t, got, "of another project")
}

func TestNonHumanKeysCountWorking(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := nonHumanKeysIn(ctx, t, db)
	shortened := w.key("shortened", w.payroll, w.alice)
	shortened.ExpiresAtMs = nonHumanKeysNow + 1
	w.write(
		ctx, t,
		w.key("works", w.backup, w.alice), w.ranOut(w.key("ran-out", w.backup, w.alice)),
		w.revoked(w.key("revoked", w.backup, w.alice), "revoked", 30),
		shortened, w.key("took-over", w.payroll, w.alice),
	)
	for name, test := range map[string]struct {
		identityID string
		atMs       int64
		want       int
	}{
		"none":                                  {w.betas, nonHumanKeysNow, 0},
		"one of three":                          {w.backup, nonHumanKeysNow, 1},
		"before one ran out":                    {w.backup, nonHumanKeysNow - 1, 2},
		"one that is about to stop still works": {w.payroll, nonHumanKeysNow, 2},
		"at the moment it stops it works no longer": {w.payroll, nonHumanKeysNow + 1, 1},
		"all ran out": {w.payroll, nonHumanKeysEnd, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := w.keys.CountWorking(ctx, w.projectID, test.identityID, test.atMs)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestNonHumanKeysByPublicKey(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := nonHumanKeysIn(ctx, t, db)
	works, revoked := w.key("works", w.backup, w.alice), w.key("revoked", w.backup, w.alice)
	swept := w.ranOut(w.key("swept", w.payroll, w.alice))
	w.write(ctx, t, works, revoked, swept)
	stopped, err := w.keys.Revoke(ctx, w.projectID, w.backup, "revoked", "compromised", 30)
	require.NoError(t, err)
	require.True(t, stopped)
	revoked = w.revoked(revoked, "compromised", 30)
	gone, err := w.keys.DeleteStopped(ctx, w.projectID, nonHumanKeysNow+1, 1000)
	require.NoError(t, err)
	require.Equal(t, 2, gone, "the revoked one too")
	w.write(ctx, t, revoked)

	elsewhere := storetest.Project(t, db)
	for name, test := range map[string]struct {
		ctx     context.Context
		public  []byte
		want    *identity.NonHumanKey
		retired bool
	}{
		"held and working":             {ctx, works.PublicKey, &works, false},
		"held and revoked":             {ctx, revoked.PublicKey, &revoked, true},
		"its key is gone":              {ctx, swept.PublicKey, nil, true},
		"neither":                      {ctx, []byte("another"), nil, false},
		"held in another project":      {elsewhere, works.PublicKey, nil, false},
		"retired in another project":   {elsewhere, swept.PublicKey, nil, false},
		"the beginning of a held one":  {ctx, works.PublicKey[:5], nil, false},
		"nothing is the key of nobody": {ctx, []byte{}, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, retired, err := w.keys.ByPublicKey(test.ctx, identity.ProjectOf(test.ctx).ID, test.public)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
			assert.Equal(t, test.retired, retired)
		})
	}
}

func TestNonHumanKeysInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := nonHumanKeysIn(ctx, t, db)
	first := w.key("first", w.backup, w.alice)
	first.CreatedBy, first.FirstAddedAtMs, first.LastUsedAtMs = w.backup, 5, 20

	added, err := w.keys.Insert(ctx, first)
	require.NoError(t, err)
	assert.True(t, added)
	assert.Equal(t, map[string]identity.NonHumanKey{"first": first}, w.kept(ctx, t))

	for name, identityID := range map[string]string{"the same identity has it": w.backup, "another one has it": w.payroll} {
		t.Run(name, func(t *testing.T) {
			again := w.key("again", identityID, w.bob)
			again.PublicKey = first.PublicKey
			added, err := w.keys.Insert(ctx, again)
			require.NoError(t, err)
			assert.False(t, added)
			assert.Equal(t, map[string]identity.NonHumanKey{"first": first}, w.kept(ctx, t), "the one there is as it was")
		})
	}
	t.Run("another project may have it", func(t *testing.T) {
		elsewhere := storetest.Project(t, db)
		other := nonHumanKeysIn(elsewhere, t, db)
		same := other.key("first", other.backup, other.alice)
		same.PublicKey = first.PublicKey
		added, err := other.keys.Insert(elsewhere, same)
		require.NoError(t, err)
		assert.True(t, added)
	})
	t.Run("two at once add one", func(t *testing.T) {
		added := adminAtOnce(ctx, t, db, []string{"left", "right"}, func(ctx context.Context, id string) (bool, error) {
			key := w.key(id, w.payroll, w.alice)
			key.PublicKey = []byte("the public half of both")
			return w.keys.Insert(ctx, key)
		})
		assert.Equal(t, 1, added)
	})
	t.Run("what the table refuses is a fault", func(t *testing.T) {
		wrong := w.key("wrong", w.backup, w.alice)
		wrong.Algorithm = "rsa"
		_, err := w.keys.Insert(ctx, wrong)
		require.ErrorContains(t, err, "non_human_identity_keys_algorithm_check")

		sameID := w.key("first", w.backup, w.alice)
		sameID.PublicKey = []byte("another")
		_, err = w.keys.Insert(ctx, sameID)
		require.Error(t, err, "an id that is taken")
	})
}

func TestNonHumanKeysRevoke(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := nonHumanKeysIn(ctx, t, db)
	works, ranOut := w.key("works", w.backup, w.alice), w.ranOut(w.key("ran-out", w.backup, w.alice))
	w.write(ctx, t, works, ranOut)

	for _, test := range []struct {
		name, identityID, id, reason string
		atMs                         int64
		want                         bool
	}{
		{name: "another identity's", identityID: w.payroll, id: "works", reason: "revoked", atMs: nonHumanKeysNow},
		{name: "none", identityID: w.backup, id: "nothing", reason: "revoked", atMs: nonHumanKeysNow},
		{name: "one that ran out at that moment", identityID: w.backup, id: "ran-out", reason: "revoked", atMs: nonHumanKeysNow},
		{name: "working", identityID: w.backup, id: "works", reason: "compromised", atMs: nonHumanKeysNow, want: true},
		{name: "again", identityID: w.backup, id: "works", reason: "revoked", atMs: nonHumanKeysNow + 1},
		{name: "again by a server whose clock is behind", identityID: w.backup, id: "works", reason: "revoked", atMs: nonHumanKeysNow - 1},
	} {
		// One after the other, as each finds what the one before left.
		stopped, err := w.keys.Revoke(ctx, w.projectID, test.identityID, test.id, test.reason, test.atMs)
		require.NoError(t, err, test.name)
		assert.Equal(t, test.want, stopped, test.name)
	}
	assert.Equal(t, map[string]identity.NonHumanKey{
		"works": w.revoked(works, "compromised", nonHumanKeysNow), "ran-out": ranOut,
	}, w.kept(ctx, t), "the first reason stays, and one that ran out was never revoked")
	assert.Equal(t, []nonHumanKeysRetired{{works.PublicKey, nonHumanKeysNow, "compromised"}}, w.retired(ctx, t))

	elsewhere := storetest.Project(t, db)
	other := nonHumanKeysIn(elsewhere, t, db)
	other.write(elsewhere, t, other.key("theirs", other.backup, other.alice))
	stopped, err := w.keys.Revoke(ctx, w.projectID, other.backup, "theirs", "revoked", nonHumanKeysNow)
	require.NoError(t, err)
	assert.False(t, stopped, "one of another project")
}

func TestNonHumanKeysRevokeAll(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)

	// Alice added keys to two of Acme's identities, one of which the identity rotated from since.
	written := func(ctx context.Context, t *testing.T) nonHumanKeysWorld {
		t.Helper()
		w := nonHumanKeysIn(ctx, t, db)
		rotated := w.key("rotated", w.backup, w.alice)
		rotated.CreatedBy, rotated.CreatedAtMs = w.backup, 20
		w.write(
			ctx, t,
			w.key("hers", w.backup, w.alice), rotated, w.key("bobs", w.backup, w.bob),
			w.revoked(w.key("stopped", w.backup, w.alice), "compromised", 30), w.ranOut(w.key("ran-out", w.payroll, w.alice)),
			w.key("payroll", w.payroll, w.alice), w.key("beta", w.betas, w.alice), w.key("own", w.alicesOwn, w.alice),
		)
		return w
	}
	for name, test := range map[string]struct {
		which func(w nonHumanKeysWorld) store.NonHumanKeysOf
		want  []string
	}{
		"an identity's": {func(w nonHumanKeysWorld) store.NonHumanKeysOf {
			return store.NonHumanKeysOf{IdentityIDs: []string{w.backup}}
		}, []string{"bobs", "hers", "rotated"}},
		"those of two identities": {func(w nonHumanKeysWorld) store.NonHumanKeysOf {
			return store.NonHumanKeysOf{IdentityIDs: []string{w.payroll, w.alicesOwn}}
		}, []string{"own", "payroll"}},
		"an adder's in one company": {func(w nonHumanKeysWorld) store.NonHumanKeysOf {
			return store.NonHumanKeysOf{TenantID: "acme", AdderID: w.alice}
		}, []string{"hers", "rotated", "payroll"}},
		"somebody who added none there": {func(w nonHumanKeysWorld) store.NonHumanKeysOf {
			return store.NonHumanKeysOf{TenantID: "beta", AdderID: w.bob}
		}, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			w := written(ctx, t)
			before, which := w.kept(ctx, t), test.which(w)

			got, err := w.keys.RevokeAll(ctx, w.projectID, which, "adder_left", nonHumanKeysNow)
			require.NoError(t, err)
			assert.Equal(t, test.want, nonHumanKeysIDs(got))

			want, retired := before, []nonHumanKeysRetired{}
			for _, key := range got {
				assert.Equal(t, w.revoked(before[key.ID], "adder_left", nonHumanKeysNow), key, "it is returned as it now is")
				want[key.ID] = key
				retired = append(retired, nonHumanKeysRetired{key.PublicKey, nonHumanKeysNow, "adder_left"})
			}
			assert.Equal(t, want, w.kept(ctx, t), "and no other key changed")
			assert.ElementsMatch(t, retired, w.retired(ctx, t))

			again, err := w.keys.RevokeAll(ctx, w.projectID, which, "adder_left", nonHumanKeysNow+1)
			require.NoError(t, err)
			assert.Empty(t, again)
		})
	}

	w := written(ctx, t)
	for name, which := range map[string]store.NonHumanKeysOf{
		"nothing named":                    {},
		"no adder":                         {TenantID: "acme"},
		"an adder and no company":          {AdderID: w.alice},
		"identities and an adder":          {IdentityIDs: []string{w.backup}, TenantID: "acme", AdderID: w.alice},
		"identities and a company":         {IdentityIDs: []string{w.backup}, TenantID: "acme"},
		"an empty list, and nobody either": {IdentityIDs: []string{}},
	} {
		t.Run(name+" is a fault", func(t *testing.T) {
			before := w.kept(ctx, t)
			_, err := w.keys.RevokeAll(ctx, w.projectID, which, "revoked", nonHumanKeysNow)
			require.ErrorContains(t, err, "which keys is not said")
			assert.Equal(t, before, w.kept(ctx, t))
		})
	}
}

func TestNonHumanKeysAddedBy(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := nonHumanKeysIn(ctx, t, db)
	hers, rotated := w.key("b-hers", w.payroll, w.alice), w.key("a-rotated", w.payroll, w.alice)
	rotated.CreatedBy = w.payroll
	first := w.key("z-first", w.backup, w.alice)
	w.write(
		ctx, t,
		hers, rotated, first,
		w.ranOut(w.key("ran-out", w.payroll, w.alice)), w.revoked(w.key("revoked", w.payroll, w.alice), "revoked", 30),
		w.key("bobs", w.payroll, w.bob), w.key("own", w.alicesOwn, w.alice), w.key("beta", w.betas, w.alice),
	)

	got, err := w.keys.AddedBy(ctx, w.projectID, "acme", w.alice, nonHumanKeysNow)
	require.NoError(t, err)
	assert.Equal(t, []identity.NonHumanKey{first, rotated, hers}, got)

	got, err = w.keys.AddedBy(ctx, w.projectID, "beta", w.bob, nonHumanKeysNow)
	require.NoError(t, err)
	assert.Empty(t, got)

	_, err = w.keys.AddedBy(ctx, w.projectID, "acme", "", nonHumanKeysNow)
	require.ErrorContains(t, err, "which keys is not said")
}

func TestNonHumanKeysShorten(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := nonHumanKeysIn(ctx, t, db)
	w.write(ctx, t, w.key("works", w.backup, w.alice), w.revoked(w.key("revoked", w.backup, w.alice), "revoked", 30))

	for _, test := range []struct {
		name       string
		toMs, want int64
	}{
		{"earlier", 700, 700},
		{"later leaves it", 900, 700},
		{"past its first end", nonHumanKeysEnd + 1, 700},
	} {
		// One after the other, as each finds what the one before left.
		got, err := w.keys.Shorten(ctx, w.projectID, w.backup, "works", test.toMs)
		require.NoError(t, err, test.name)
		assert.Equal(t, test.want, got, test.name)
		assert.Equal(t, test.want, w.kept(ctx, t)["works"].ExpiresAtMs, test.name)
	}
	for name, named := range map[string]struct{ identityID, id string }{
		"a revoked one":      {w.backup, "revoked"},
		"another identity's": {w.payroll, "works"},
		"none":               {w.backup, "nothing"},
	} {
		_, err := w.keys.Shorten(ctx, w.projectID, named.identityID, named.id, 600)
		require.Error(t, err, name)
	}
}

func TestNonHumanKeysUsed(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := nonHumanKeysIn(ctx, t, db)
	w.write(ctx, t, w.key("used", w.backup, w.alice), w.key("other", w.backup, w.alice))

	for _, test := range []struct {
		name       string
		atMs, want int64
	}{
		{"the first time", 100, 100},
		{"later", 200, 200},
		{"one that was accepted before that", 150, 200},
	} {
		// One after the other, as each finds what the one before left.
		require.NoError(t, w.keys.Used(ctx, w.projectID, "used", test.atMs), test.name)
		assert.Equal(t, test.want, w.kept(ctx, t)["used"].LastUsedAtMs, test.name)
	}
	assert.Zero(t, w.kept(ctx, t)["other"].LastUsedAtMs)
}

func TestNonHumanKeysMoveAdder(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := nonHumanKeysIn(ctx, t, db)
	works, revoked := w.key("works", w.backup, w.alice), w.revoked(w.key("revoked", w.payroll, w.alice), "revoked", 30)
	rotated, nobodys := w.key("rotated", w.backup, w.alice), w.key("nobodys", w.betas, "")
	rotated.CreatedBy = w.backup
	w.write(ctx, t, works, revoked, rotated, nobodys)

	require.NoError(t, w.keys.MoveAdder(ctx, w.projectID, w.bob, w.alice), "Bob added none")
	require.NoError(t, w.keys.MoveAdder(ctx, w.projectID, "", w.bob), "one that names nobody goes to nobody")
	assert.Equal(t, map[string]identity.NonHumanKey{
		"works": works, "revoked": revoked, "rotated": rotated, "nobodys": nobodys,
	}, w.kept(ctx, t))

	require.NoError(t, w.keys.MoveAdder(ctx, w.projectID, w.alice, w.bob))
	works.FirstAddedBy, revoked.FirstAddedBy, rotated.FirstAddedBy = w.bob, w.bob, w.bob
	assert.Equal(t, map[string]identity.NonHumanKey{
		"works": works, "revoked": revoked, "rotated": rotated, "nobodys": nobodys,
	}, w.kept(ctx, t), "and who wrote each stays")
}

func TestNonHumanKeysDeleteStopped(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)

	t.Run("those that stopped before then, and their public keys stay retired", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		w := nonHumanKeysIn(ctx, t, db)
		ranOut, late := w.ranOut(w.key("ran-out", w.backup, w.alice)), w.key("late", w.backup, w.alice)
		late.ExpiresAtMs = nonHumanKeysNow + 1
		byHand := w.key("by-hand", w.payroll, w.alice)
		works := w.key("works", w.backup, w.alice)
		w.write(ctx, t, ranOut, late, byHand, works, w.revoked(w.key("revoked", w.backup, w.alice), "adder_left", 30))
		stopped, err := w.keys.Revoke(ctx, w.projectID, w.payroll, "by-hand", "compromised", 40)
		require.NoError(t, err)
		require.True(t, stopped)

		gone, err := w.keys.DeleteStopped(ctx, w.projectID, nonHumanKeysNow+1, 1000)
		require.NoError(t, err)
		assert.Equal(t, 3, gone)
		assert.Equal(t, map[string]identity.NonHumanKey{"late": late, "works": works}, w.kept(ctx, t), "one that stopped at that very moment stays")
		assert.Equal(t, []nonHumanKeysRetired{
			{byHand.PublicKey, 40, "compromised"},
			{ranOut.PublicKey, nonHumanKeysNow, "expired"},
			{[]byte("the public half of revoked"), 30, "adder_left"},
		}, w.retired(ctx, t))

		held, retired, err := w.keys.ByPublicKey(ctx, w.projectID, ranOut.PublicKey)
		require.NoError(t, err)
		assert.Nil(t, held)
		assert.True(t, retired)

		gone, err = w.keys.DeleteStopped(ctx, w.projectID, nonHumanKeysNow+1, 1000)
		require.NoError(t, err)
		assert.Zero(t, gone)
	})
	t.Run("the longest stopped first, as many as are asked for, and each by one sweep", func(t *testing.T) {
		t.Parallel()
		w := nonHumanKeysIn(ctx, t, db)
		w.write(
			ctx, t,
			w.revoked(w.key("third", w.backup, w.alice), "revoked", 40), w.revoked(w.key("first", w.backup, w.alice), "revoked", 20),
			w.revoked(w.key("second", w.backup, w.alice), "revoked", 30),
		)
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			gone, err := w.keys.DeleteStopped(inside, w.projectID, nonHumanKeysNow, 2)
			require.NoError(t, err)
			assert.Equal(t, 2, gone)
			assert.Contains(t, w.kept(inside, t), "third")

			// It neither waits for the first sweep nor counts what that one holds.
			gone, err = w.keys.DeleteStopped(ctx, w.projectID, nonHumanKeysNow, 1000)
			require.NoError(t, err)
			assert.Equal(t, 1, gone)
			return nil
		}))
		assert.Empty(t, w.kept(ctx, t))
	})
	t.Run("another project's stay", func(t *testing.T) {
		t.Parallel()
		ctx, elsewhere := storetest.Project(t, db), storetest.Project(t, db)
		other := nonHumanKeysIn(elsewhere, t, db)
		other.write(elsewhere, t, other.ranOut(other.key("theirs", other.backup, other.alice)))
		gone, err := other.keys.DeleteStopped(ctx, identity.ProjectOf(ctx).ID, nonHumanKeysEnd, 1000)
		require.NoError(t, err)
		assert.Zero(t, gone)
		assert.Contains(t, other.kept(elsewhere, t), "theirs")
	})
}
