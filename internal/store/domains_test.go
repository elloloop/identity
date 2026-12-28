package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// domainTenant adds a company to the project of ctx and returns its id.
func domainTenant(ctx context.Context, t *testing.T, db *store.DB, name string) string {
	t.Helper()
	id := identity.NewID()
	_, err := db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, '', 'claimed', 1, 1)`, id, identity.ProjectOf(ctx).ID, name)
	require.NoError(t, err)
	return id
}

// domainRow is a domain a company of the project of ctx added at 1000 and has not proved, changed by change.
func domainRow(ctx context.Context, tenantID, name string, change ...func(*identity.Domain)) identity.Domain {
	row := identity.Domain{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Domain: name,
		VerificationMethod: "dns_txt", Status: "pending", CreatedAtMs: 1000, UpdatedAtMs: 1000,
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

func domainIn(status string) func(*identity.Domain) {
	return func(row *identity.Domain) { row.Status = status }
}

// domainProvedAt makes a row one that its company proved at a time.
func domainProvedAt(atMs int64) func(*identity.Domain) {
	return func(row *identity.Domain) { row.Status, row.VerifiedAtMs, row.UpdatedAtMs = "verified", atMs, atMs }
}

// domainFor makes a row one that stands for another.
func domainFor(main identity.Domain) func(*identity.Domain) {
	return func(row *identity.Domain) { row.AliasOfDomainID = main.ID }
}

func domainAddedAt(atMs int64) func(*identity.Domain) {
	return func(row *identity.Domain) { row.CreatedAtMs = atMs }
}

func domainAdd(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.Domain) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "domains", rows...))
}

// domainRead returns a domain that has to be there.
func domainRead(ctx context.Context, t *testing.T, db *store.DB, id string) identity.Domain {
	t.Helper()
	row, err := store.NewDomains(db).ByID(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, row, "the domain %s", id)
	return *row
}

func TestDomainsOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	domains := store.NewDomains(db)
	acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")

	verified := domainRow(ctx, acme, "verified.example", domainProvedAt(9000), domainAddedAt(1000))
	pending := domainRow(ctx, acme, "pending.example", domainAddedAt(2000))
	failed := domainRow(ctx, acme, "failed.example", domainIn("failed"), domainAddedAt(3000))
	waiting := domainRow(ctx, acme, "waiting.example", domainIn("waiting"), domainAddedAt(4000))
	twin := domainRow(ctx, acme, "twin.example", domainAddedAt(4000))
	waiting.ID, twin.ID = "a-"+waiting.ID, "b-"+twin.ID
	alias := domainRow(ctx, acme, "alias.example", domainProvedAt(9000), domainFor(verified), domainAddedAt(5000))
	domainAdd(ctx, t, db, twin, verified, alias, pending, waiting, failed, domainRow(ctx, beta, "beta.example", domainAddedAt(2500)))

	t.Run("every status, the newest first, and two of one millisecond by id", func(t *testing.T) {
		got, err := domains.Of(ctx, acme)
		require.NoError(t, err)
		assert.Equal(t, []identity.Domain{alias, waiting, twin, failed, pending, verified}, got)
	})
	t.Run("a company with none", func(t *testing.T) {
		got, err := domains.Of(ctx, domainTenant(ctx, t, db, "Gamma"))
		require.NoError(t, err)
		assert.Empty(t, got)
	})
	t.Run("another project's", func(t *testing.T) {
		got, err := domains.Of(storetest.Project(t, db), acme)
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}

func TestDomainsByID(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	row := domainRow(ctx, domainTenant(ctx, t, db, "Acme"), "acme.example")
	domainAdd(ctx, t, db, row)

	for name, test := range map[string]struct {
		ctx  context.Context
		id   string
		want *identity.Domain
	}{
		"there":             {ctx, row.ID, &row},
		"unknown":           {ctx, "nothing", nil},
		"another project's": {storetest.Project(t, db), row.ID, nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := store.NewDomains(db).ByID(test.ctx, test.id)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestDomainsHoldName(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	domains := store.NewDomains(db)
	hold := func(names ...string) func(ctx context.Context) error {
		return func(ctx context.Context) error { return domains.HoldName(ctx, names...) }
	}

	t.Run("outside a transaction", func(t *testing.T) {
		require.ErrorIs(t, domains.HoldName(ctx, "acme.example"), store.ErrNoTransaction)
	})
	t.Run("a second transaction for the same name waits", func(t *testing.T) {
		sessionTurns(ctx, t, db, hold("acme.example"), hold("acme.example"))
	})
	t.Run("one of two names is enough to wait", func(t *testing.T) {
		sessionTurns(ctx, t, db, hold("beta.example", "acme.example"), hold("acme.example"))
	})
	t.Run("another name and another project do not wait", func(t *testing.T) {
		elsewhere := storetest.Project(t, db)
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			if err := domains.HoldName(inside, "acme.example"); err != nil {
				return err
			}
			assert.False(t, namesWaits(ctx, t, db, hold("beta.example")))
			assert.False(t, namesWaits(elsewhere, t, db, hold("acme.example")))
			return nil
		}))
	})
	t.Run("two names given in both orders both end", func(t *testing.T) {
		for range 20 {
			sessionAtOnce(ctx, t, db, hold("acme.example", "beta.example"), hold("beta.example", "acme.example"))
		}
	})
}

func TestDomainsVerified(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
	main := domainRow(ctx, acme, "acme.example", domainProvedAt(5000))
	alias := domainRow(ctx, acme, "alias.example", domainProvedAt(6000), domainFor(main))
	capitals := domainRow(ctx, acme, "Capitals.example", domainProvedAt(7000))
	domainAdd(ctx, t, db, main, alias, capitals,
		domainRow(ctx, beta, "acme.example"),
		domainRow(ctx, beta, "pending.example"),
		domainRow(ctx, beta, "failed.example", domainIn("failed")),
		domainRow(ctx, beta, "waiting.example", domainIn("waiting")))

	for name, test := range map[string]struct {
		ctx    context.Context
		domain string
		want   *identity.Domain
	}{
		"verified, though another company added it too": {ctx, "acme.example", &main},
		"an alias gives its own row":                    {ctx, "alias.example", &alias},
		"a row in capitals":                             {ctx, "capitals.example", &capitals},
		"pending":                                       {ctx, "pending.example", nil},
		"failed":                                        {ctx, "failed.example", nil},
		"waiting":                                       {ctx, "waiting.example", nil},
		"a subdomain is a domain of its own":            {ctx, "mail.acme.example", nil},
		"nobody's":                                      {ctx, "nobody.example", nil},
		"another project's":                             {storetest.Project(t, db), "acme.example", nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := store.NewDomains(db).Verified(test.ctx, test.domain)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestDomainsControl(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	acme := domainTenant(ctx, t, db, "Acme")
	main := domainRow(ctx, acme, "acme.example", domainProvedAt(5000))
	ended := domainRow(ctx, acme, "ended.example", domainIn("failed"))
	domainAdd(ctx, t, db, main, ended,
		domainRow(ctx, acme, "alias.example", domainProvedAt(6000), domainFor(main)),
		domainRow(ctx, acme, "of-ended.example", domainProvedAt(6000), domainFor(ended)),
		domainRow(ctx, acme, "lost.example", domainIn("failed"), domainFor(main)),
		domainRow(ctx, acme, "pending.example"))

	for name, test := range map[string]struct {
		ctx    context.Context
		domain string
		want   *store.DomainControl
	}{
		"a main domain": {ctx, "acme.example", &store.DomainControl{Domain: main, NameVerifiedAtMs: 5000}},
		"an alias gives the main one and its own time": {ctx, "alias.example", &store.DomainControl{Domain: main, NameVerifiedAtMs: 6000}},
		"an alias of one that is not verified":         {ctx, "of-ended.example", nil},
		"an alias that is not verified itself":         {ctx, "lost.example", nil},
		"pending":                                      {ctx, "pending.example", nil},
		"nobody's":                                     {ctx, "nobody.example", nil},
		"another project's":                            {storetest.Project(t, db), "acme.example", nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := store.NewDomains(db).Control(test.ctx, test.domain)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestDomainsAdd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	domains := store.NewDomains(db)
	acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")

	t.Run("every column", func(t *testing.T) {
		row := identity.Domain{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: acme, Domain: "every.example",
			VerificationMethod: "staff", Status: "verified", VerifiedAtMs: 3000, AllowJoin: true,
			AliasOfDomainID: "another", LegacyTxtChallenge: true, CreatedAtMs: 1000, UpdatedAtMs: 2000,
		}
		added, err := domains.Add(ctx, row)
		require.NoError(t, err)
		assert.True(t, added)
		assert.Equal(t, row, domainRead(ctx, t, db, row.ID))
	})

	first := domainRow(ctx, acme, "acme.example")
	domainAdd(ctx, t, db, first)
	for name, test := range map[string]struct {
		row  identity.Domain
		want bool
	}{
		"the same name again":              {domainRow(ctx, acme, "acme.example"), false},
		"the same name in capitals":        {domainRow(ctx, acme, "ACME.example"), false},
		"the same name at another company": {domainRow(ctx, beta, "acme.example"), true},
		"another name":                     {domainRow(ctx, acme, "second.example"), true},
	} {
		t.Run(name, func(t *testing.T) {
			added, err := domains.Add(ctx, test.row)
			require.NoError(t, err)
			assert.Equal(t, test.want, added)
			got, err := domains.ByID(ctx, test.row.ID)
			require.NoError(t, err)
			assert.Equal(t, test.want, got != nil)
		})
	}
	assert.Equal(t, first, domainRead(ctx, t, db, first.ID))

	t.Run("two at once add one", func(t *testing.T) {
		var added [2]bool
		call := func(n int) func(context.Context) error {
			return func(ctx context.Context) (err error) {
				added[n], err = domains.Add(ctx, domainRow(ctx, acme, "race.example"))
				return err
			}
		}
		sessionAtOnce(ctx, t, db, call(0), call(1))
		assert.NotEqual(t, added[0], added[1])
	})
	t.Run("verified while another company has it verified", func(t *testing.T) {
		domainAdd(ctx, t, db, domainRow(ctx, acme, "held.example", domainProvedAt(5000)))
		_, err := domains.Add(ctx, domainRow(ctx, beta, "held.example", domainProvedAt(6000)))
		domainRefused(t, err, "domains_one_verified")
	})
	t.Run("a row of another project", func(t *testing.T) {
		row := domainRow(storetest.Project(t, db), acme, "elsewhere.example")
		_, err := domains.Add(ctx, row)
		require.ErrorIs(t, err, store.ErrOtherProject)
		got, err := domains.ByID(ctx, row.ID)
		require.NoError(t, err)
		assert.Nil(t, got)
	})
}

// domainRefused fails unless err is what the database says of a row that breaks a constraint.
func domainRefused(t *testing.T, err error, constraint string) {
	t.Helper()
	var pg *pgconn.PgError
	require.ErrorAs(t, err, &pg)
	assert.Equal(t, constraint, pg.ConstraintName)
}

func TestDomainsSetState(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	domains := store.NewDomains(db)
	acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
	main := domainRow(ctx, acme, "main.example", domainProvedAt(2000))
	domainAdd(ctx, t, db, main)
	proved := store.DomainState{Status: "verified", Method: "dns_txt", VerifiedAtMs: 5000, AtMs: 5000}
	failed := store.DomainState{Status: "failed", Method: "dns_txt", AtMs: 5000}

	for name, test := range map[string]struct {
		row  identity.Domain
		from string
		to   store.DomainState
		want func(*identity.Domain) // nil where nothing is to change
	}{
		"pending to verified": {
			domainRow(ctx, acme, "a.example"), "pending", proved,
			func(d *identity.Domain) { d.Status, d.VerifiedAtMs, d.UpdatedAtMs = "verified", 5000, 5000 },
		},
		"verified by staff": {
			domainRow(ctx, acme, "b.example", domainIn("waiting")), "waiting",
			store.DomainState{Status: "verified", Method: "staff", VerifiedAtMs: 5000, AtMs: 5000},
			func(d *identity.Domain) {
				d.Status, d.VerificationMethod, d.VerifiedAtMs, d.UpdatedAtMs = "verified", "staff", 5000, 5000
			},
		},
		"pending to failed": {
			domainRow(ctx, acme, "c.example"), "pending", failed,
			func(d *identity.Domain) { d.Status, d.UpdatedAtMs = "failed", 5000 },
		},
		"failed to verified": {
			domainRow(ctx, acme, "d.example", domainIn("failed")), "failed", proved,
			func(d *identity.Domain) { d.Status, d.VerifiedAtMs, d.UpdatedAtMs = "verified", 5000, 5000 },
		},
		"to waiting": {
			domainRow(ctx, acme, "e.example"), "pending",
			store.DomainState{Status: "waiting", Method: "dns_txt", AtMs: 5000},
			func(d *identity.Domain) { d.Status, d.UpdatedAtMs = "waiting", 5000 },
		},
		"verified to failed loses the time and the alias": {
			domainRow(ctx, acme, "f.example", domainProvedAt(3000), domainFor(main)), "verified", failed,
			func(d *identity.Domain) {
				d.Status, d.VerifiedAtMs, d.AliasOfDomainID, d.UpdatedAtMs = "failed", 0, "", 5000
			},
		},
		"not in the status named": {domainRow(ctx, acme, "g.example", domainIn("failed")), "pending", proved, nil},
	} {
		t.Run(name, func(t *testing.T) {
			domainAdd(ctx, t, db, test.row)
			moved, err := domains.SetState(ctx, test.row.ID, test.from, test.to)
			require.NoError(t, err)
			assert.Equal(t, test.want != nil, moved)
			want := test.row
			if test.want != nil {
				test.want(&want)
			}
			assert.Equal(t, want, domainRead(ctx, t, db, test.row.ID))
		})
	}

	t.Run("unknown, and another project's", func(t *testing.T) {
		moved, err := domains.SetState(ctx, "nothing", "pending", proved)
		require.NoError(t, err)
		assert.False(t, moved)
		moved, err = domains.SetState(storetest.Project(t, db), main.ID, "verified", failed)
		require.NoError(t, err)
		assert.False(t, moved)
		assert.Equal(t, main, domainRead(ctx, t, db, main.ID))
	})
	t.Run("two at once move it once", func(t *testing.T) {
		row := domainRow(ctx, acme, "race.example")
		domainAdd(ctx, t, db, row)
		var moved [2]bool
		call := func(n int) func(context.Context) error {
			return func(ctx context.Context) (err error) {
				moved[n], err = domains.SetState(ctx, row.ID, "pending", proved)
				return err
			}
		}
		sessionAtOnce(ctx, t, db, call(0), call(1))
		assert.NotEqual(t, moved[0], moved[1])
	})
	t.Run("a name another company has verified", func(t *testing.T) {
		row := domainRow(ctx, beta, main.Domain)
		domainAdd(ctx, t, db, row)
		_, err := domains.SetState(ctx, row.ID, "pending", proved)
		domainRefused(t, err, "domains_one_verified")
	})
}

func TestDomainsAliases(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	domains := store.NewDomains(db)
	acme := domainTenant(ctx, t, db, "Acme")
	main := domainRow(ctx, acme, "acme.example", domainProvedAt(2000))
	second := domainRow(ctx, acme, "b.example", domainProvedAt(3000), domainFor(main))
	first := domainRow(ctx, acme, "a.example", domainProvedAt(4000), domainFor(main))
	domainAdd(ctx, t, db, main, second, first, domainRow(ctx, acme, "c.example", domainProvedAt(5000)))

	for name, test := range map[string]struct {
		ctx  context.Context
		id   string
		want []identity.Domain
	}{
		"two in the order of their names":  {ctx, main.ID, []identity.Domain{first, second}},
		"none":                             {ctx, first.ID, []identity.Domain{}},
		"an empty id is not every domain":  {ctx, "", []identity.Domain{}},
		"another project's are not listed": {storetest.Project(t, db), main.ID, []identity.Domain{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := domains.Aliases(test.ctx, test.id)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestDomainsSetAlias(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	domains := store.NewDomains(db)
	acme := domainTenant(ctx, t, db, "Acme")
	main := domainRow(ctx, acme, "acme.example", domainProvedAt(2000))
	domainAdd(ctx, t, db, main)

	for name, test := range map[string]struct {
		row  identity.Domain
		of   func(id string) string
		want bool
	}{
		"set":                      {domainRow(ctx, acme, "a.example", domainProvedAt(3000)), func(string) string { return main.ID }, true},
		"ended":                    {domainRow(ctx, acme, "b.example", domainProvedAt(3000), domainFor(main)), func(string) string { return "" }, true},
		"itself":                   {domainRow(ctx, acme, "c.example", domainProvedAt(3000)), func(id string) string { return id }, false},
		"one that is not verified": {domainRow(ctx, acme, "d.example"), func(string) string { return main.ID }, false},
	} {
		t.Run(name, func(t *testing.T) {
			domainAdd(ctx, t, db, test.row)
			set, err := domains.SetAlias(ctx, test.row.ID, test.of(test.row.ID), 5000)
			require.NoError(t, err)
			assert.Equal(t, test.want, set)
			want := test.row
			if test.want {
				want.AliasOfDomainID, want.UpdatedAtMs = test.of(test.row.ID), 5000
			}
			assert.Equal(t, want, domainRead(ctx, t, db, test.row.ID))
		})
	}
	t.Run("unknown, and another project's", func(t *testing.T) {
		row := domainRow(ctx, acme, "e.example", domainProvedAt(3000))
		domainAdd(ctx, t, db, row)
		for id, in := range map[string]context.Context{"nothing": ctx, row.ID: storetest.Project(t, db)} {
			set, err := domains.SetAlias(in, id, main.ID, 5000)
			require.NoError(t, err)
			assert.False(t, set)
		}
		assert.Equal(t, row, domainRead(ctx, t, db, row.ID))
	})
}

func TestDomainsSetJoin(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	domains := store.NewDomains(db)
	row := domainRow(ctx, domainTenant(ctx, t, db, "Acme"), "acme.example")
	domainAdd(ctx, t, db, row)

	for _, step := range []struct {
		name  string
		allow bool
		atMs  int64
		want  bool
	}{
		{"on", true, 2000, true},
		{"on again writes nothing", true, 3000, false},
		{"off", false, 4000, true},
		{"off again writes nothing", false, 5000, false},
	} {
		written, err := domains.SetJoin(ctx, row.ID, step.allow, step.atMs)
		require.NoError(t, err, step.name)
		assert.Equal(t, step.want, written, step.name)
		if step.want {
			row.AllowJoin, row.UpdatedAtMs = step.allow, step.atMs
		}
		assert.Equal(t, row, domainRead(ctx, t, db, row.ID), step.name)
	}
	for id, in := range map[string]context.Context{"nothing": ctx, row.ID: storetest.Project(t, db)} {
		written, err := domains.SetJoin(in, id, true, 6000)
		require.NoError(t, err)
		assert.False(t, written, "unknown, and another project's")
	}
	assert.Equal(t, row, domainRead(ctx, t, db, row.ID))
}

func TestDomainsDelete(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	domains := store.NewDomains(db)
	acme := domainTenant(ctx, t, db, "Acme")
	row, stays := domainRow(ctx, acme, "acme.example", domainProvedAt(2000)), domainRow(ctx, acme, "stays.example")
	domainAdd(ctx, t, db, row, stays)

	for _, step := range []struct {
		name string
		ctx  context.Context
		want bool
	}{
		{"another project's stays", storetest.Project(t, db), false},
		{"there", ctx, true},
		{"gone already", ctx, false},
	} {
		gone, err := domains.Delete(step.ctx, row.ID)
		require.NoError(t, err, step.name)
		assert.Equal(t, step.want, gone, step.name)
	}
	left, err := domains.Of(ctx, acme)
	require.NoError(t, err)
	assert.Equal(t, []identity.Domain{stays}, left)
}
