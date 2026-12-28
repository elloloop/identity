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

// visitID is the id of a company that visitCompany made. Ids of companies are unique over all projects.
func visitID(ctx context.Context, company string) string {
	return identity.ProjectOf(ctx).ID + "-" + company
}

// visitCompany writes a company.
func visitCompany(ctx context.Context, t *testing.T, db *store.DB, company string) {
	t.Helper()
	_, err := db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 'claimed', 1, 1)`,
		visitID(ctx, company), identity.ProjectOf(ctx).ID, company)
	require.NoError(t, err)
}

// visitPlace gives an account a place in a company, and returns the place's id.
func visitPlace(ctx context.Context, t *testing.T, db *store.DB, company, userID string) string {
	t.Helper()
	id := identity.NewID()
	_, err := db.Exec(ctx, `
		INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $4::text || '/mail', 'added', 'member', 'active', 1, 1)`, id, identity.ProjectOf(ctx).ID, visitID(ctx, company), userID)
	require.NoError(t, err)
	return id
}

// visitPlaceGone deletes a place.
func visitPlaceGone(ctx context.Context, t *testing.T, db *store.DB, membershipID string) {
	t.Helper()
	_, err := db.Exec(ctx, `DELETE FROM tenant_memberships WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, membershipID)
	require.NoError(t, err)
}

// visitAdd writes a visit as it is given, in the project of ctx.
func visitAdd(ctx context.Context, t *testing.T, db *store.DB, visit identity.TenantVisit) identity.TenantVisit {
	t.Helper()
	visit.ProjectID = identity.ProjectOf(ctx).ID
	require.NoError(t, store.Insert(ctx, db, "tenant_visits", visit))
	return visit
}

// visitRead returns the visit of a session at a company, or nil.
func visitRead(ctx context.Context, t *testing.T, db *store.DB, sid, company string) *identity.TenantVisit {
	t.Helper()
	visit, err := storetest.Visit(ctx, db, sid, visitID(ctx, company))
	require.NoError(t, err)
	return visit
}

func TestTenantVisitsOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	acme, beta := visitID(ctx, "acme"), visitID(ctx, "beta")
	inside := visitAdd(ctx, t, db, identity.TenantVisit{
		SID: "a", TenantID: acme, MembershipID: "place", EnteredAtMs: 1, LastUsedAtMs: 2, GlassBrokenAtMs: 3, EndedAtMs: 4,
	})
	ended := visitAdd(ctx, t, db, identity.TenantVisit{SID: "a", TenantID: beta, MembershipID: "other", LastUsedAtMs: 5, EndedAtMs: 6})

	for _, tc := range []struct {
		name          string
		ctx           context.Context
		sid, tenantID string
		want          *identity.TenantVisit
	}{
		{name: "inside, every column", ctx: ctx, sid: "a", tenantID: acme, want: &inside},
		{name: "ended", ctx: ctx, sid: "a", tenantID: beta, want: &ended},
		{name: "none of the session", ctx: ctx, sid: "b", tenantID: acme},
		{name: "none at the company", ctx: ctx, sid: "a", tenantID: "unknown"},
		{name: "another project's", ctx: storetest.Project(t, db), sid: "a", tenantID: acme},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := storetest.Visit(tc.ctx, db, tc.sid, tc.tenantID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestTenantVisitsWrite(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 1)
	visits, alice, acme := store.NewTenantVisits(db), storetest.AccountID(ctx, 1), visitID(ctx, "acme")
	visitCompany(ctx, t, db, "acme")
	place := visitPlace(ctx, t, db, "acme", alice)
	entry := func(sid string, atMs int64) identity.TenantVisit {
		return identity.TenantVisit{
			ProjectID: identity.ProjectOf(ctx).ID, SID: sid, TenantID: acme, MembershipID: place, EnteredAtMs: atMs, LastUsedAtMs: atMs,
		}
	}
	write := func(t *testing.T, visit, was identity.TenantVisit, want bool) {
		t.Helper()
		written, err := visits.Write(ctx, visit, was)
		require.NoError(t, err)
		assert.Equal(t, want, written)
	}
	left := func(t *testing.T, want identity.TenantVisit) {
		t.Helper()
		assert.Equal(t, &want, visitRead(ctx, t, db, want.SID, "acme"))
	}

	t.Run("the first entry", func(t *testing.T) {
		first := entry("a", 100)
		write(t, first, identity.TenantVisit{}, true)
		left(t, first)
		write(t, entry("a", 200), identity.TenantVisit{}, false)
		left(t, first)
	})
	t.Run("entered again, by another place and past the rule", func(t *testing.T) {
		was := visitAdd(ctx, t, db, entry("b", 100))
		again := entry("b", 200)
		again.MembershipID, again.GlassBrokenAtMs = "another", 200
		write(t, again, was, true)
		left(t, again)
	})
	t.Run("after it was ended", func(t *testing.T) {
		was := visitAdd(ctx, t, db, identity.TenantVisit{SID: "c", TenantID: acme, MembershipID: place, LastUsedAtMs: 100, EndedAtMs: 150})
		write(t, entry("c", 200), was, true)
		want := entry("c", 200)
		want.EndedAtMs = 150
		left(t, want)
	})
	t.Run("ended since it was read", func(t *testing.T) {
		sessionAdd(ctx, t, db, "d", alice)
		was := visitAdd(ctx, t, db, entry("d", 100))
		_, err := visits.EndIn(ctx, acme, []string{alice}, 150)
		require.NoError(t, err)
		write(t, entry("d", 200), was, false)
		left(t, identity.TenantVisit{
			ProjectID: was.ProjectID, SID: "d", TenantID: acme, MembershipID: place, LastUsedAtMs: 100, EndedAtMs: 150,
		})
	})
	t.Run("ended, and ended again since it was read", func(t *testing.T) {
		sessionAdd(ctx, t, db, "e", alice)
		was := visitAdd(ctx, t, db, identity.TenantVisit{SID: "e", TenantID: acme, MembershipID: place, LastUsedAtMs: 100, EndedAtMs: 110})
		_, err := visits.EndIn(ctx, acme, []string{alice}, 150)
		require.NoError(t, err)
		write(t, entry("e", 200), was, false)
	})
	t.Run("used since it was read", func(t *testing.T) {
		was := visitAdd(ctx, t, db, entry("f", 100))
		_, err := visits.Use(ctx, "f", acme, 300)
		require.NoError(t, err)
		write(t, entry("f", 200), was, true)
		want := entry("f", 200)
		want.LastUsedAtMs = 300
		left(t, want)
	})
	t.Run("gone since it was read", func(t *testing.T) {
		write(t, entry("g", 200), entry("g", 100), false)
		assert.Nil(t, visitRead(ctx, t, db, "g", "acme"))
	})
	t.Run("two first entries at once", func(t *testing.T) {
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			written, err := visits.Write(ctx, entry("h", 100), identity.TenantVisit{})
			assert.True(t, written)
			return err
		}, func(ctx context.Context) error {
			written, err := visits.Write(ctx, entry("h", 200), identity.TenantVisit{})
			assert.False(t, written)
			return err
		})
		left(t, entry("h", 100))
	})
	t.Run("an end and an entry at once", func(t *testing.T) {
		sessionAdd(ctx, t, db, "i", alice)
		was := visitAdd(ctx, t, db, entry("i", 100))
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			_, err := visits.EndIn(ctx, acme, []string{alice}, 150)
			return err
		}, func(ctx context.Context) error {
			written, err := visits.Write(ctx, entry("i", 200), was)
			assert.False(t, written)
			return err
		})
		assert.Zero(t, visitRead(ctx, t, db, "i", "acme").EnteredAtMs)
	})
}

func TestTenantVisitsUse(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	acme := visitID(ctx, "acme")

	for _, tc := range []struct {
		name  string
		visit identity.TenantVisit
		atMs  int64
		want  bool
		used  int64
	}{
		{name: "later", visit: identity.TenantVisit{EnteredAtMs: 100, LastUsedAtMs: 100}, atMs: 200, want: true, used: 200},
		{name: "earlier", visit: identity.TenantVisit{EnteredAtMs: 100, LastUsedAtMs: 300}, atMs: 200, want: true, used: 300},
		{name: "past the rule after an entry", visit: identity.TenantVisit{EnteredAtMs: 100, LastUsedAtMs: 100, GlassBrokenAtMs: 150}, atMs: 200, want: true, used: 200},
		{name: "past the rule alone", visit: identity.TenantVisit{LastUsedAtMs: 100, GlassBrokenAtMs: 100}, atMs: 200, used: 100},
		{name: "ended", visit: identity.TenantVisit{LastUsedAtMs: 100, EndedAtMs: 150}, atMs: 200, used: 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			visit := tc.visit
			visit.SID, visit.TenantID, visit.MembershipID = tc.name, acme, "place"
			visit = visitAdd(ctx, t, db, visit)
			used, err := store.NewTenantVisits(db).Use(ctx, tc.name, acme, tc.atMs)
			require.NoError(t, err)
			assert.Equal(t, tc.want, used)
			visit.LastUsedAtMs = tc.used
			assert.Equal(t, &visit, visitRead(ctx, t, db, tc.name, "acme"))
		})
	}
	t.Run("none, and another project's", func(t *testing.T) {
		used, err := store.NewTenantVisits(db).Use(ctx, "unknown", acme, 900)
		require.NoError(t, err)
		assert.False(t, used)
		used, err = store.NewTenantVisits(db).Use(storetest.Project(t, db), "later", acme, 900)
		require.NoError(t, err)
		assert.False(t, used)
		assert.Equal(t, int64(200), visitRead(ctx, t, db, "later", "acme").LastUsedAtMs)
	})
}

func TestTenantVisitsEndIn(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 9)
	visits, acme, beta := store.NewTenantVisits(db), visitID(ctx, "acme"), visitID(ctx, "beta")
	visitCompany(ctx, t, db, "acme")
	visitCompany(ctx, t, db, "beta")
	people := 0
	// person returns another account, with a place at Acme.
	person := func(t *testing.T) (userID, place string) {
		t.Helper()
		people++
		userID = storetest.AccountID(ctx, people)
		return userID, visitPlace(ctx, t, db, "acme", userID)
	}
	end := func(t *testing.T, atMs int64, userIDs ...string) []store.VisitEnded {
		t.Helper()
		ended, err := visits.EndIn(ctx, acme, userIDs, atMs)
		require.NoError(t, err)
		return ended
	}
	over := func(sid, place string, usedAtMs, endedAtMs int64) *identity.TenantVisit {
		return &identity.TenantVisit{
			ProjectID: identity.ProjectOf(ctx).ID, SID: sid, TenantID: acme, MembershipID: place, LastUsedAtMs: usedAtMs, EndedAtMs: endedAtMs,
		}
	}

	t.Run("two sessions of one person, one by the rule and one past it", func(t *testing.T) {
		alice, place := person(t)
		visitPlace(ctx, t, db, "beta", alice)
		sessionAdd(ctx, t, db, "a2", alice)
		sessionAdd(ctx, t, db, "a1", alice)
		visitAdd(ctx, t, db, identity.TenantVisit{SID: "a1", TenantID: acme, MembershipID: place, EnteredAtMs: 100, LastUsedAtMs: 120})
		visitAdd(ctx, t, db, identity.TenantVisit{SID: "a2", TenantID: acme, MembershipID: place, LastUsedAtMs: 110, GlassBrokenAtMs: 110})
		other := visitAdd(ctx, t, db, identity.TenantVisit{SID: "a1", TenantID: beta, MembershipID: "beta's", EnteredAtMs: 100, LastUsedAtMs: 100})

		assert.Equal(t, []store.VisitEnded{{SID: "a1", UserID: alice}, {SID: "a2", UserID: alice}}, end(t, 200, alice))
		assert.Equal(t, over("a1", place, 120, 200), visitRead(ctx, t, db, "a1", "acme"), "its last use stays")
		assert.Equal(t, over("a2", place, 110, 200), visitRead(ctx, t, db, "a2", "acme"))
		assert.Equal(t, &other, visitRead(ctx, t, db, "a1", "beta"), "another company's visit is untouched")

		assert.Empty(t, end(t, 300, alice), "what ended before is not returned again")
		assert.Equal(t, over("a1", place, 120, 300), visitRead(ctx, t, db, "a1", "acme"), "what it proved since then is of before too")
	})
	t.Run("one that never entered gets a row", func(t *testing.T) {
		bob, place := person(t)
		sessionAdd(ctx, t, db, "b", bob)
		assert.Empty(t, end(t, 200, bob))
		assert.Equal(t, over("b", place, 0, 200), visitRead(ctx, t, db, "b", "acme"))
	})
	t.Run("the session is over", func(t *testing.T) {
		carol, _ := person(t)
		sessionAdd(ctx, t, db, "c", carol, sessionOver(100))
		assert.Empty(t, end(t, 200, carol))
		assert.Nil(t, visitRead(ctx, t, db, "c", "acme"))
	})
	t.Run("somebody without a place, and somebody not named", func(t *testing.T) {
		dave, place := person(t)
		sessionAdd(ctx, t, db, "d", dave)
		inside := visitAdd(ctx, t, db, identity.TenantVisit{SID: "d", TenantID: acme, MembershipID: place, EnteredAtMs: 100, LastUsedAtMs: 100})
		without := storetest.AccountID(ctx, 9)
		sessionAdd(ctx, t, db, "e", without)
		assert.Empty(t, end(t, 200, without))
		assert.Nil(t, visitRead(ctx, t, db, "e", "acme"))
		assert.Empty(t, end(t, 200), "nobody named")
		assert.Equal(t, &inside, visitRead(ctx, t, db, "d", "acme"))
	})
	t.Run("another project's", func(t *testing.T) {
		frank, place := person(t)
		sessionAdd(ctx, t, db, "f", frank)
		inside := visitAdd(ctx, t, db, identity.TenantVisit{SID: "f", TenantID: acme, MembershipID: place, EnteredAtMs: 100, LastUsedAtMs: 100})
		ended, err := visits.EndIn(storetest.Project(t, db), acme, []string{frank}, 200)
		require.NoError(t, err)
		assert.Empty(t, ended)
		assert.Equal(t, &inside, visitRead(ctx, t, db, "f", "acme"))
	})
	t.Run("an entry at the same moment that was first is ended", func(t *testing.T) {
		grace, place := person(t)
		sessionAdd(ctx, t, db, "g", grace)
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			written, err := visits.Write(ctx, identity.TenantVisit{
				ProjectID: identity.ProjectOf(ctx).ID, SID: "g", TenantID: acme, MembershipID: place, EnteredAtMs: 150, LastUsedAtMs: 150,
			}, identity.TenantVisit{})
			assert.True(t, written)
			return err
		}, func(ctx context.Context) error {
			ended, err := visits.EndIn(ctx, acme, []string{grace}, 200)
			assert.Equal(t, []store.VisitEnded{{SID: "g", UserID: grace}}, ended)
			return err
		})
		assert.Equal(t, over("g", place, 150, 200), visitRead(ctx, t, db, "g", "acme"))
	})
	t.Run("it waits for nobody who holds the session", func(t *testing.T) {
		heidi, place := person(t)
		sessionAdd(ctx, t, db, "h", heidi)
		visitAdd(ctx, t, db, identity.TenantVisit{SID: "h", TenantID: acme, MembershipID: place, EnteredAtMs: 100, LastUsedAtMs: 100})
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			_, err := store.NewSessions(db).Hold(inside, "h")
			require.NoError(t, err)
			second, stop := context.WithTimeout(ctx, sessionPatience)
			defer stop()
			ended, err := visits.EndIn(second, acme, []string{heidi}, 200)
			assert.Len(t, ended, 1)
			return err
		}))
	})
}

func TestTenantVisitsEndPlace(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	type scene struct {
		ctx                context.Context
		alice, acme, place string
	}
	start := func(t *testing.T) scene {
		t.Helper()
		ctx := storetest.Project(t, db)
		storetest.Accounts(ctx, t, db, 1)
		visitCompany(ctx, t, db, "acme")
		alice := storetest.AccountID(ctx, 1)
		return scene{ctx: ctx, alice: alice, acme: visitID(ctx, "acme"), place: visitPlace(ctx, t, db, "acme", alice)}
	}
	end := func(t *testing.T, s scene, membershipID string) (ended []store.VisitEnded) {
		t.Helper()
		require.NoError(t, db.InTx(s.ctx, func(ctx context.Context) (err error) {
			ended, err = store.NewTenantVisits(db).EndPlace(ctx, membershipID, 200)
			return err
		}))
		return ended
	}
	inside := func(s scene, sid string) identity.TenantVisit {
		return identity.TenantVisit{SID: sid, TenantID: s.acme, MembershipID: s.place, EnteredAtMs: 100, LastUsedAtMs: 120}
	}
	over := func(s scene, sid string, usedAtMs, endedAtMs int64) *identity.TenantVisit {
		return &identity.TenantVisit{
			ProjectID: identity.ProjectOf(s.ctx).ID, SID: sid, TenantID: s.acme, MembershipID: s.place, LastUsedAtMs: usedAtMs, EndedAtMs: endedAtMs,
		}
	}

	t.Run("two sessions inside, one of them past the rule, and one ended before", func(t *testing.T) {
		s := start(t)
		for _, sid := range []string{"c", "b", "a"} {
			sessionAdd(s.ctx, t, db, sid, s.alice)
		}
		visitAdd(s.ctx, t, db, inside(s, "b"))
		past := inside(s, "a")
		past.EnteredAtMs, past.GlassBrokenAtMs = 0, 100
		visitAdd(s.ctx, t, db, past)
		before := visitAdd(s.ctx, t, db, *over(s, "c", 90, 95))

		assert.Equal(t, []store.VisitEnded{{SID: "a", UserID: s.alice}, {SID: "b", UserID: s.alice}}, end(t, s, s.place))
		assert.Equal(t, over(s, "a", 120, 200), visitRead(s.ctx, t, db, "a", "acme"))
		assert.Equal(t, over(s, "b", 120, 200), visitRead(s.ctx, t, db, "b", "acme"))
		assert.Equal(t, &before, visitRead(s.ctx, t, db, "c", "acme"))
	})
	t.Run("another place of the same person", func(t *testing.T) {
		s := start(t)
		visitCompany(s.ctx, t, db, "beta")
		sessionAdd(s.ctx, t, db, "a", s.alice)
		kept := visitAdd(s.ctx, t, db, inside(s, "a"))
		assert.Empty(t, end(t, s, visitPlace(s.ctx, t, db, "beta", s.alice)))
		assert.Equal(t, &kept, visitRead(s.ctx, t, db, "a", "acme"))
	})
	t.Run("none", func(t *testing.T) {
		s := start(t)
		assert.Empty(t, end(t, s, s.place))
		assert.Empty(t, end(t, s, "unknown"))
	})
	t.Run("another project's", func(t *testing.T) {
		s, other := start(t), start(t)
		sessionAdd(s.ctx, t, db, "a", s.alice)
		kept := visitAdd(s.ctx, t, db, inside(s, "a"))
		assert.Empty(t, end(t, other, s.place))
		assert.Equal(t, &kept, visitRead(s.ctx, t, db, "a", "acme"))
	})
	t.Run("a place that is gone keeps the visits of live sessions alone", func(t *testing.T) {
		s := start(t)
		sessionAdd(s.ctx, t, db, "live", s.alice)
		sessionAdd(s.ctx, t, db, "over", s.alice, sessionOver(150))
		visitAdd(s.ctx, t, db, inside(s, "live"))
		visitAdd(s.ctx, t, db, inside(s, "over"))
		visitAdd(s.ctx, t, db, *over(s, "forgotten", 90, 95))
		visitPlaceGone(s.ctx, t, db, s.place)

		assert.Equal(t, []store.VisitEnded{{SID: "live", UserID: s.alice}}, end(t, s, s.place))
		assert.Equal(t, []string{"live"}, sessionSIDs(s.ctx, t, db, "tenant_visits"))
		assert.Equal(t, over(s, "live", 120, 200), visitRead(s.ctx, t, db, "live", "acme"))
	})
	t.Run("a place that is still there keeps when the person was last in", func(t *testing.T) {
		s := start(t)
		sessionAdd(s.ctx, t, db, "over", s.alice, sessionOver(150))
		visitAdd(s.ctx, t, db, inside(s, "over"))
		last := visitAdd(s.ctx, t, db, *over(s, "forgotten", 90, 95))

		assert.Empty(t, end(t, s, s.place), "a session that is over is not inside")
		assert.Equal(t, over(s, "over", 120, 200), visitRead(s.ctx, t, db, "over", "acme"))
		assert.Equal(t, &last, visitRead(s.ctx, t, db, "forgotten", "acme"))
	})
	t.Run("outside a transaction", func(t *testing.T) {
		s := start(t)
		_, err := store.NewTenantVisits(db).EndPlace(s.ctx, s.place, 200)
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})
}
