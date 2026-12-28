package store_test

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// lookRow is a look that alice saves at 1000 for a company of the project of ctx, over the version that is given.
func lookRow(ctx context.Context, tenantID string, over int64, help string) identity.TenantLook {
	return identity.TenantLook{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, LogoURL: "https://cdn.example.com/acme.png", Help: help,
		Language: "pt-BR", Version: over, UpdatedBy: "alice", UpdatedAtMs: 1000,
	}
}

// lookRows returns every look of the project of ctx.
func lookRows(ctx context.Context, t *testing.T, db *store.DB) []identity.TenantLook {
	t.Helper()
	rows, err := store.All[identity.TenantLook](ctx, db, `
		SELECT `+store.Columns[identity.TenantLook]()+` FROM tenant_looks WHERE project_id = $1 ORDER BY tenant_id`,
		identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return rows
}

func TestTenantLooksShown(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	looks, projectID := store.NewTenantLooks(db), identity.ProjectOf(ctx).ID
	primary := func(domain string) func(*identity.Tenant) {
		return func(row *identity.Tenant) { row.PrimaryDomain = domain }
	}
	company := func(ctx context.Context, name string, change ...func(*identity.Tenant)) string {
		row := companyRow(ctx, name, 1, change...)
		companyAdd(ctx, t, db, row)
		return row.ID
	}

	acme := company(ctx, "acme", primary("Acme.example"))
	domainAdd(ctx, t, db,
		domainRow(ctx, acme, "before.example", domainProvedAt(1000)),
		domainRow(ctx, acme, "acme.example", domainProvedAt(2000)))
	_, err := looks.Save(ctx, lookRow(ctx, acme, 0, "IT desk, extension 200"))
	require.NoError(t, err)

	beta := company(ctx, "beta")
	domainAdd(ctx, t, db,
		domainRow(ctx, beta, "z.example", domainProvedAt(1000)),
		domainRow(ctx, beta, "b.example", domainProvedAt(2000)),
		domainRow(ctx, beta, "a.example", domainProvedAt(2000)))

	gone := company(ctx, "gone", primary("gone.example"))
	domainAdd(ctx, t, db,
		domainRow(ctx, gone, "gone.example", domainIn("failed")),
		domainRow(ctx, gone, "c.example", domainProvedAt(3000)),
		domainRow(ctx, gone, "b-of-gone.example", domainProvedAt(3000)))

	aliased := company(ctx, "aliased", primary("other.example"))
	main := domainRow(ctx, aliased, "main.example", domainProvedAt(2000))
	domainAdd(ctx, t, db, main, domainRow(ctx, aliased, "other.example", domainProvedAt(1000), domainFor(main)))

	byProduct := func(row *identity.Domain) { row.VerificationMethod = "product" }
	given := company(ctx, "given", primary("given.mail.example"))
	domainAdd(ctx, t, db, domainRow(ctx, given, "given.mail.example", domainProvedAt(1000), byProduct))
	both := company(ctx, "both", primary("both.mail.example"))
	domainAdd(ctx, t, db,
		domainRow(ctx, both, "both.mail.example", domainProvedAt(1000), byProduct),
		domainRow(ctx, both, "both.example", domainProvedAt(2000)))

	waits := company(ctx, "waits", primary("waits.example"))
	domainAdd(ctx, t, db,
		domainRow(ctx, waits, "waits.example"),
		domainRow(ctx, waits, "staff.example", domainIn("waiting")))

	suspended := company(ctx, "suspended", companyIn("suspended"))
	latent := company(ctx, "latent", companyIn("latent"))
	other := storetest.Project(t, db)
	theirs := company(other, "theirs")

	bare := func(id, name, domain string, live bool) identity.ShownTenant {
		return identity.ShownTenant{TenantID: id, Name: name, Domain: domain, Live: live}
	}
	for name, c := range map[string]struct {
		ids  []string
		want []identity.ShownTenant
	}{
		"a look and a primary domain": {[]string{acme}, []identity.ShownTenant{{
			TenantID: acme, Name: "acme", Domain: "acme.example", LogoURL: "https://cdn.example.com/acme.png",
			Help: "IT desk, extension 200", Language: "pt-BR", Version: 1, UpdatedAtMs: 1000, Live: true,
		}}},
		"no look, and no primary domain among three": {[]string{beta}, []identity.ShownTenant{bare(beta, "beta", "z.example", true)}},
		"a primary domain that is verified no more":  {[]string{gone}, []identity.ShownTenant{bare(gone, "gone", "b-of-gone.example", true)}},
		"a domain that is another name of one":       {[]string{aliased}, []identity.ShownTenant{bare(aliased, "aliased", "main.example", true)}},
		"a domain the product gave":                  {[]string{given}, []identity.ShownTenant{bare(given, "given", "", true)}},
		"one the product gave, and one of its own":   {[]string{both}, []identity.ShownTenant{bare(both, "both", "both.example", true)}},
		"domains that wait to be verified":           {[]string{waits}, []identity.ShownTenant{bare(waits, "waits", "", true)}},
		"a suspended one":                            {[]string{suspended}, []identity.ShownTenant{bare(suspended, "suspended", "", false)}},
		"one nobody has claimed":                     {[]string{latent}, []identity.ShownTenant{bare(latent, "latent", "", false)}},
		"one of another project":                     {[]string{theirs}, nil},
		"an id of nothing":                           {[]string{"nothing"}, nil},
		"several, in the order of their ids": {[]string{suspended, theirs, latent, suspended}, []identity.ShownTenant{
			bare(latent, "latent", "", false), bare(suspended, "suspended", "", false),
		}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := looks.Shown(ctx, projectID, c.ids)
			require.NoError(t, err)
			if c.want == nil {
				assert.Empty(t, got)
				return
			}
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("no ids ask nothing", func(t *testing.T) {
		got, err := looks.Shown(context.Background(), projectID, nil)
		require.NoError(t, err, "a statement without a project in its context would be refused")
		assert.Empty(t, got)
	})
	t.Run("the look of a company in another project stays there", func(t *testing.T) {
		_, err := looks.Save(other, lookRow(other, theirs, 0, "Theirs"))
		require.NoError(t, err)
		got, err := looks.Shown(ctx, projectID, []string{theirs, acme})
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, acme, got[0].TenantID)
	})
}

func TestTenantLooksSave(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	looks := store.NewTenantLooks(db)
	// kept saves a look that is there afterwards at its version, and returns it.
	kept := func(t *testing.T, l identity.TenantLook, version int64) identity.TenantLook {
		t.Helper()
		got, err := looks.Save(ctx, l)
		require.NoError(t, err)
		require.NotNil(t, got)
		l.Version = version
		assert.Equal(t, l, *got)
		return *got
	}

	acme, beta, empty := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta"), domainTenant(ctx, t, db, "Empty")
	others := kept(t, lookRow(ctx, beta, 0, "Ask Bob"), 1)
	kept(t, lookRow(ctx, acme, 0, "Ask Alice"), 1)
	next := lookRow(ctx, acme, 1, "")
	next.LogoURL, next.Language, next.UpdatedBy, next.UpdatedAtMs = "", "de", "bob", 2000
	now := kept(t, next, 2)

	for name, l := range map[string]identity.TenantLook{
		"over an old version":                lookRow(ctx, acme, 1, "Too late"),
		"over a version nobody wrote yet":    lookRow(ctx, acme, 3, "Too early"),
		"as the first where one is there":    lookRow(ctx, acme, 0, "Not the first"),
		"over a version where there is none": lookRow(ctx, empty, 3, "Of nothing"),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := looks.Save(ctx, l)
			require.NoError(t, err)
			assert.Nil(t, got)
			assert.ElementsMatch(t, []identity.TenantLook{now, others}, lookRows(ctx, t, db), "nothing changed")
		})
	}

	t.Run("two at once over one version", func(t *testing.T) {
		for _, over := range []int64{0, 1, 2} {
			saves := []identity.TenantLook{lookRow(ctx, empty, over, "One"), lookRow(ctx, empty, over, "Two")}
			got, errs := make([]*identity.TenantLook, 2), make([]error, 2)
			start := make(chan struct{})
			var both sync.WaitGroup
			for i, l := range saves {
				both.Go(func() {
					<-start
					got[i], errs[i] = looks.Save(ctx, l)
				})
			}
			close(start)
			both.Wait()
			require.NoError(t, errs[0])
			require.NoError(t, errs[1])
			require.NotEqual(t, got[0] == nil, got[1] == nil, "one of the two is written over version %d", over)
			won := got[0]
			if won == nil {
				won = got[1]
			}
			assert.Equal(t, over+1, won.Version)
			assert.ElementsMatch(t, []identity.TenantLook{now, others, *won}, lookRows(ctx, t, db))
		}
	})
}
