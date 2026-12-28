package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestForADomain(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	set := Settings{OIDC: &OIDCSettings{Issuer: "https://signin.acme.example", ClientID: "acme-client"}}
	acme := b.company(ctx, t, "acme.example", "acme.test")
	second := b.domain(ctx, acme.TenantID, "second.example")
	forOthers := b.connection(ctx, t, acme.TenantID, set)
	forSecond := b.connection(ctx, t, acme.TenantID, set, provingFor(second.DomainID))
	b.connection(ctx, t, b.company(ctx, t, "drafted.example").TenantID, set, provingDraft(""))
	b.connection(ctx, t, b.company(ctx, t, "ended.example").TenantID, set, provingOff)
	b.company(ctx, t, "without.example")

	for _, tc := range []struct{ name, domain, want string }{
		{"one for the domain", "second.example", forSecond.ID},
		{"one for every other", "acme.example", forOthers.ID},
		{"an alias", "acme.test", forOthers.ID},
		{"a subdomain nobody verified", "mail.acme.example", ""},
		{"only a draft", "drafted.example", ""},
		{"one that is off", "ended.example", ""},
		{"a company that has none", "without.example", ""},
		{"a domain of nobody's", "nobody.example", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := b.For(ctx, tc.domain)
			require.NoError(t, err)
			if tc.want == "" {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tc.want, got.ID)
		})
	}

	t.Run("the project takes none", func(t *testing.T) {
		for _, take := range []func(*identity.ProjectWays){
			func(w *identity.ProjectWays) { w.CompanySignIn = false },
			func(w *identity.ProjectWays) { w.Allowed = []string{identity.WayEmailCode} },
		} {
			project := identity.ProjectOf(ctx)
			take(&project.Ways)
			got, err := b.For(identity.WithProject(ctx, project), "acme.example")
			require.NoError(t, err)
			assert.Nil(t, got)
		}
	})

	t.Run("the same domain in another project", func(t *testing.T) {
		got, err := b.For(provingTaken(storetest.Project(t, b.db)), "acme.example")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("whose the domain is cannot be read", func(t *testing.T) {
		b.rules.err = errProving
		defer func() { b.rules.err = nil }()
		got, err := b.For(ctx, "acme.example")
		require.ErrorIs(t, err, errProving)
		assert.Nil(t, got)
	})
}

func TestOf(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	set := Settings{OIDC: &OIDCSettings{Issuer: "https://signin.acme.example", ClientID: "acme-client"}}
	acme, beta := b.company(ctx, t, "acme.example"), b.company(ctx, t, "beta.example")
	created := func(ms int64) func(*identity.SignInConnection) {
		return func(row *identity.SignInConnection) { row.CreatedAtMs = ms }
	}
	on := b.connection(ctx, t, acme.TenantID, set, created(1))
	draft := b.connection(ctx, t, acme.TenantID, set, provingDraft(on.ID), created(2))
	off := b.connection(ctx, t, acme.TenantID, set, provingOff, created(3))
	b.connection(ctx, t, beta.TenantID, set)

	rows, err := b.Of(ctx, acme.TenantID)
	require.NoError(t, err)
	assert.Equal(t, []identity.SignInConnection{on, draft, off}, rows)
}

func TestPick(t *testing.T) {
	t.Parallel()
	row := func(id, state, domainID string) identity.SignInConnection {
		return identity.SignInConnection{ID: id, State: state, DomainID: domainID}
	}
	mine, other := row("mine", StateOn, "domain-1"), row("other", StateOn, "domain-2")
	forAll := row("for-all", StateOn, "")
	for _, tc := range []struct {
		name string
		rows []identity.SignInConnection
		want string
	}{
		{"both are there", []identity.SignInConnection{mine, forAll}, "mine"},
		{"both, the other way round", []identity.SignInConnection{forAll, mine}, "mine"},
		{"only the one for all", []identity.SignInConnection{other, forAll}, "for-all"},
		{"only another domain's", []identity.SignInConnection{other}, ""},
		{
			"a draft for the domain and one that is on for all",
			[]identity.SignInConnection{row("draft", StateDraft, "domain-1"), forAll},
			"for-all",
		},
		{"one that is off for the domain", []identity.SignInConnection{row("off", StateOff, "domain-1")}, ""},
		{"none", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := pick(tc.rows, "domain-1")
			if tc.want == "" {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tc.want, got.ID)
		})
	}
}

func TestSpeaksFor(t *testing.T) {
	t.Parallel()
	conn := func(id, state, domainID, replacesID string) identity.SignInConnection {
		return identity.SignInConnection{ID: id, TenantID: "acme", State: state, DomainID: domainID, ReplacesID: replacesID}
	}
	domain := func(tenantID, domainID string) *identity.Controller {
		return &identity.Controller{TenantID: tenantID, DomainID: domainID, Domain: "acme.example"}
	}
	forOne, forAll := conn("for-one", StateOn, "domain-1", ""), conn("for-all", StateOn, "", "")
	for _, tc := range []struct {
		name string
		conn identity.SignInConnection
		c    *identity.Controller
		rows []identity.SignInConnection
		want bool
	}{
		// An alias comes with the domain it stands for, so the two are one case here.
		{"its domain, or an alias of it", forOne, domain("acme", "domain-1"), []identity.SignInConnection{forOne}, true},
		{"another domain of the company", forOne, domain("acme", "domain-2"), []identity.SignInConnection{forOne}, false},
		{"another company's domain", forOne, domain("beta", "domain-1"), []identity.SignInConnection{forOne}, false},
		{"another company's, for all others", forAll, domain("beta", "domain-1"), []identity.SignInConnection{forAll}, false},
		{"nobody's", forAll, nil, []identity.SignInConnection{forAll}, false},
		{"for all others", forAll, domain("acme", "domain-1"), []identity.SignInConnection{forAll}, true},
		{
			"for all others while one names this domain", forAll, domain("acme", "domain-1"),
			[]identity.SignInConnection{forAll, forOne},
			false,
		},
		{
			"for all others while one names another", forAll, domain("acme", "domain-2"),
			[]identity.SignInConnection{forAll, forOne},
			true,
		},
		{
			"for all others while only a draft names it", forAll, domain("acme", "domain-1"),
			[]identity.SignInConnection{forAll, conn("draft", StateDraft, "domain-1", "")},
			true,
		},
		{
			"a draft for all others that takes the place of the one that names it",
			conn("draft", StateDraft, "", "for-one"), domain("acme", "domain-1"),
			[]identity.SignInConnection{forOne},
			true,
		},
		{
			"a draft for all others beside one that names it",
			conn("draft", StateDraft, "", "for-all"), domain("acme", "domain-1"),
			[]identity.SignInConnection{forAll, forOne},
			false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, speaksFor(tc.conn, tc.c, tc.rows))
		})
	}
}
