package store_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// parentalRow is a consent Pat gave for a child, under an id that no other project has.
func parentalRow(ctx context.Context, id, childID string, change ...func(*store.ParentalConsent)) store.ParentalConsent {
	projectID := identity.ProjectOf(ctx).ID
	c := store.ParentalConsent{
		ID: projectID + "-" + id, ProjectID: projectID, ChildUserID: childID, ConsentingUserID: "pat",
		PolicyVersion: "2026-06", Factors: "passkey,verified_phone", SteppedUp: true,
		ConsentIP: "203.0.113.7", ConsentUserAgent: "Browser/1", GrantedAtMs: guardiansNow, Market: "GB",
	}
	for _, change := range change {
		change(&c)
	}
	return c
}

// parentalAdd keeps a consent and returns it.
func parentalAdd(ctx context.Context, t *testing.T, db *store.DB, id, childID string, change ...func(*store.ParentalConsent)) store.ParentalConsent {
	t.Helper()
	c := parentalRow(ctx, id, childID, change...)
	require.NoError(t, store.NewParentalConsents(db).Insert(ctx, c))
	return c
}

// parentalBy is a change that makes a consent one that somebody else gave.
func parentalBy(userID string) func(*store.ParentalConsent) {
	return func(c *store.ParentalConsent) { c.ConsentingUserID = userID }
}

// parentalAt is a change that says when a consent was given.
func parentalAt(atMs int64) func(*store.ParentalConsent) {
	return func(c *store.ParentalConsent) { c.GrantedAtMs = atMs }
}

// parentalTaken makes a consent one that whoever gave it took back.
func parentalTaken(c store.ParentalConsent, atMs int64) store.ParentalConsent {
	c.RevokedAtMs, c.RevokedByUserID = atMs, c.ConsentingUserID
	return c
}

// parentalKept returns every consent on record for a child, in the order of their ids.
func parentalKept(ctx context.Context, t *testing.T, db *store.DB, childID string) []store.ParentalConsent {
	t.Helper()
	kept, err := store.All[store.ParentalConsent](ctx, db, `
		SELECT `+store.Columns[store.ParentalConsent]()+` FROM parental_consents
		WHERE project_id = $1 AND child_user_id = $2 ORDER BY id`, identity.ProjectOf(ctx).ID, childID)
	require.NoError(t, err)
	return kept
}

func TestParentalConsentsInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	consents := store.NewParentalConsents(db)
	c := parentalTaken(parentalRow(ctx, "a", "robin"), guardiansNow+1)
	require.NoError(t, consents.Insert(ctx, c))
	assert.Equal(t, []store.ParentalConsent{c}, parentalKept(ctx, t, db, "robin"), "every column is read back")

	require.Error(t, consents.Insert(ctx, parentalRow(ctx, "a", "kim")), "the same id twice")
	assert.Empty(t, parentalKept(ctx, t, db, "kim"))
}

func TestParentalConsentsActive(t *testing.T) {
	t.Parallel()
	db, ctx, elsewhere, ids := guardiansFamily(t)
	pat, sam, robin, kim, alex := ids[0], ids[1], ids[2], ids[3], ids[4]
	consents := store.NewParentalConsents(db)
	older := parentalAdd(ctx, t, db, "a", robin, parentalBy(pat), parentalAt(guardiansNow-1))
	newer := parentalAdd(ctx, t, db, "b", robin, parentalBy(sam))
	require.NoError(t, consents.Insert(ctx, parentalTaken(parentalRow(ctx, "c", robin, parentalBy(pat)), guardiansNow+1)))
	first := parentalAdd(ctx, t, db, "d", kim, parentalBy(pat))
	sameTime := parentalAdd(ctx, t, db, "e", kim, parentalBy(pat))
	parentalAdd(ctx, t, db, "f", kim, parentalBy(sam))
	parentalAdd(ctx, t, db, "g", alex, parentalBy(sam))

	for name, tc := range map[string]struct {
		ctx   context.Context
		child string
		want  []store.ParentalConsent
	}{
		"none": {ctx, "nobody", []store.ParentalConsent{}},
		"two of two guardians, the newest first, and none taken back":  {ctx, robin, []store.ParentalConsent{newer, older}},
		"two of the same moment, and none of who is no guardian of it": {ctx, kim, []store.ParentalConsent{first, sameTime}},
		"of a guardian in another project alone":                       {ctx, alex, []store.ParentalConsent{}},
		"another project's":                                            {elsewhere, robin, []store.ParentalConsent{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := consents.Active(tc.ctx, tc.child)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("a guardian whose account is gone", func(t *testing.T) {
		gone, err := store.NewUsers(db).Delete(ctx, sam, "")
		require.NoError(t, err)
		require.True(t, gone)
		got, err := consents.Active(ctx, robin)
		require.NoError(t, err)
		assert.Equal(t, []store.ParentalConsent{older}, got)
		assert.Contains(t, parentalKept(ctx, t, db, robin), newer, "it stays on record")
	})
}

func TestParentalConsentsRevoke(t *testing.T) {
	t.Parallel()
	const at = guardiansNow + 1000

	t.Run("one, and nothing of anybody else's", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		pats := parentalAdd(ctx, t, db, "a", "robin")
		sams := parentalAdd(ctx, t, db, "b", "robin", parentalBy("sam"))
		kims := parentalAdd(ctx, t, db, "c", "kim")

		got, err := store.NewParentalConsents(db).Revoke(ctx, "robin", "pat", "pat", at)
		require.NoError(t, err)
		assert.Equal(t, []store.ParentalConsent{parentalTaken(pats, at)}, got)
		assert.Equal(t, []store.ParentalConsent{parentalTaken(pats, at), sams}, parentalKept(ctx, t, db, "robin"))
		assert.Equal(t, []store.ParentalConsent{kims}, parentalKept(ctx, t, db, "kim"))
	})

	t.Run("two, the newest first", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		older := parentalAdd(ctx, t, db, "a", "robin", parentalAt(guardiansNow-1))
		newer := parentalAdd(ctx, t, db, "b", "robin")
		got, err := store.NewParentalConsents(db).Revoke(ctx, "robin", "pat", "pat", at)
		require.NoError(t, err)
		assert.Equal(t, []store.ParentalConsent{parentalTaken(newer, at), parentalTaken(older, at)}, got)
	})

	t.Run("none, and one taken back before keeps its time", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		before := parentalTaken(parentalRow(ctx, "a", "robin"), guardiansNow+1)
		require.NoError(t, store.NewParentalConsents(db).Insert(ctx, before))
		got, err := store.NewParentalConsents(db).Revoke(ctx, "robin", "pat", "pat", at)
		require.NoError(t, err)
		assert.Empty(t, got)
		assert.Equal(t, []store.ParentalConsent{before}, parentalKept(ctx, t, db, "robin"))
	})

	t.Run("by another guardian", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		taken := parentalAdd(ctx, t, db, "a", "robin")
		sams := parentalAdd(ctx, t, db, "b", "robin", parentalBy("sam"))
		got, err := store.NewParentalConsents(db).Revoke(ctx, "robin", "pat", "sam", at)
		require.NoError(t, err)
		taken.RevokedAtMs, taken.RevokedByUserID = at, "sam"
		assert.Equal(t, []store.ParentalConsent{taken}, got)
		assert.Equal(t, []store.ParentalConsent{taken, sams}, parentalKept(ctx, t, db, "robin"))
	})

	t.Run("in another project", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		pats := parentalAdd(ctx, t, db, "a", "robin")
		got, err := store.NewParentalConsents(db).Revoke(storetest.Project(t, db), "robin", "pat", "pat", at)
		require.NoError(t, err)
		assert.Empty(t, got)
		assert.Equal(t, []store.ParentalConsent{pats}, parentalKept(ctx, t, db, "robin"))
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t, sessionConns)
		parentalAdd(ctx, t, db, "a", "robin")
		var got [2][]store.ParentalConsent
		take := func(n int) func(ctx context.Context) error {
			return func(ctx context.Context) (err error) {
				got[n], err = store.NewParentalConsents(db).Revoke(ctx, "robin", "pat", "pat", at+int64(n))
				return err
			}
		}
		sessionAtOnce(ctx, t, db, take(0), take(1))
		assert.Len(t, append(got[0], got[1]...), 1, "the second finds none left")
	})
}

func TestParentalConsentsPutOut(t *testing.T) {
	t.Parallel()
	// ended makes a consent one that somebody took back since.
	ended := func(byID string) func(*store.ParentalConsent) {
		return func(c *store.ParentalConsent) { c.RevokedAtMs, c.RevokedByUserID = guardiansNow+1000, byID }
	}
	holds := func(*store.ParentalConsent) {}

	for name, tc := range map[string]struct {
		// gave are the consents Pat gave for Robin, one after the other.
		gave []func(*store.ParentalConsent)
		want bool
	}{
		"whoever gave none":                        {nil, false},
		"one that holds":                           {[]func(*store.ParentalConsent){holds}, false},
		"taken back by themselves":                 {[]func(*store.ParentalConsent){ended("pat")}, false},
		"taken back by somebody else":              {[]func(*store.ParentalConsent){ended("sam")}, true},
		"by themselves, and later by another":      {[]func(*store.ParentalConsent){ended("pat"), ended("sam")}, true},
		"by another, and later by themselves":      {[]func(*store.ParentalConsent){ended("sam"), ended("pat")}, false},
		"by another, and one that holds came then": {[]func(*store.ParentalConsent){ended("sam"), holds}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			for n, change := range tc.gave {
				parentalAdd(ctx, t, db, string(rune('a'+n)), "robin", parentalAt(guardiansNow+int64(n)), change)
			}
			got, err := store.NewParentalConsents(db).PutOut(ctx, "robin", "pat")
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("of that child, that person and that project alone", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		elsewhere := storetest.Project(t, db)
		parentalAdd(ctx, t, db, "a", "robin", ended("sam"))
		for name, asked := range map[string]struct {
			ctx           context.Context
			child, person string
		}{
			"another child": {ctx, "kim", "pat"}, "who took it back": {ctx, "robin", "sam"},
			"somebody else": {ctx, "robin", "lee"}, "another project": {elsewhere, "robin", "pat"},
		} {
			got, err := store.NewParentalConsents(db).PutOut(asked.ctx, asked.child, asked.person)
			require.NoError(t, err, name)
			assert.False(t, got, name)
		}
	})

	t.Run("nobody who is a guardian of the child now", func(t *testing.T) {
		t.Parallel()
		db, ctx, elsewhere, ids := guardiansFamily(t)
		pat, sam, robin := ids[0], ids[1], ids[2]
		consents, guardians := store.NewParentalConsents(db), store.NewGuardians(db)
		parentalAdd(ctx, t, db, "a", robin, parentalBy(pat), ended(sam))
		got, err := consents.PutOut(ctx, robin, pat)
		require.NoError(t, err)
		assert.False(t, got, "two accounts were made one, and the other is a guardian")

		_, err = guardians.Remove(ctx, pat, robin)
		require.NoError(t, err)
		guardiansAdd(elsewhere, t, db, pat, robin)
		got, err = consents.PutOut(ctx, robin, pat)
		require.NoError(t, err)
		assert.True(t, got, "they look after another child here, and after this one in another project")
	})
}
