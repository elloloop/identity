package tenant

import (
	"context"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// mailboxesService returns ctx for a call of the product's mail service.
func mailboxesService(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{Credential: "mail"})
}

// mailboxesAcme is Acme with a sign-in of its own for acme.example, by which alice, who owns it, came in, and with a
// second domain, acme.test, that no sign-in is for. Whoever belongs by an address there needs a code by mail.
func (b *ruleBench) mailboxesAcme(ctx context.Context, t *testing.T) (byAlice context.Context, tenantID string, second identity.Domain) {
	t.Helper()
	tenantID = b.company(ctx, t, "acme")
	first := b.verified(ctx, t, tenantID, "acme.example")
	b.signsIn(ctx, t, tenantID, "on", first.ID)
	alice := b.belongs(ctx, t, tenantID, "alice", identity.RoleOwner)
	b.proves(ctx, t, alice, identity.WayCompany)
	return ruleBy(ctx, alice), tenantID, b.verified(ctx, t, tenantID, "acme.test")
}

// marked is a domain as it is once somebody said that its mailboxes open with this login.
func marked(d identity.Domain, by string) identity.Domain {
	d.MailboxesHere, d.MailboxesSaidBy, d.UpdatedAtMs = true, by, ruleNow
	return d
}

func TestServiceSetMailboxes(t *testing.T) {
	t.Parallel()
	b, ctx := newRuleBench(t)
	byAlice, acme, domain := b.mailboxesAcme(ctx, t)
	alice := identity.CallerOf(byAlice).UserID
	beta := b.company(ctx, t, "beta", "beta.example")
	// bob and carol belong to Acme by an address there, and dave to Beta. Each comes in by a code to it. erin has an
	// address there and belongs by another, so nothing changes for them.
	for _, name := range []string{"bob", "carol"} {
		b.joins(ctx, t, acme, b.human(ctx, t, name, name+"@acme.test"), identity.RoleMember)
	}
	b.joins(ctx, t, beta, b.human(ctx, t, "dave", "dave@acme.test"), identity.RoleGuest)
	b.address(ctx, t, b.belongs(ctx, t, acme, "erin", identity.RoleMember), "erin@acme.test")
	b.quiet(t)
	row := func(t *testing.T) identity.Domain {
		t.Helper()
		row, err := b.d.Domains.ByID(ctx, domain.ID)
		require.NoError(t, err)
		require.NotNil(t, row)
		return *row
	}

	t.Run("tried, it says who would have no way in, and changes nothing", func(t *testing.T) {
		before := b.everything(ctx, t)
		got, err := b.SetMailboxes(byAlice, acme, domain.ID, true, true)
		require.NoError(t, err)
		assert.Equal(t, Marked{Domain: domain, WithoutAWay: 3}, got)
		assert.Equal(t, domain, row(t))
		assert.Equal(t, before, b.everything(ctx, t))
		b.quiet(t)
	})

	ofCompany := marked(domain, identity.MailboxesByTenant)
	t.Run("saved, it is told and written down", func(t *testing.T) {
		got, err := b.SetMailboxes(byAlice, acme, domain.ID, true, false)
		require.NoError(t, err)
		assert.Equal(t, Marked{Domain: ofCompany, WithoutAWay: 3, Saved: true}, got)
		assert.Equal(t, ofCompany, row(t))
		told, wrote := b.events.taken()
		assert.Equal(t, []identity.Event{{Type: "domain.mailboxes_changed", TenantID: acme, Address: "acme.test"}}, told)
		assert.Equal(t, []ruleWrote{{
			"domain_changed", acme, alice, domain.ID,
			`{"action":"mailboxes_here","domain":"acme.test","said_by":"tenant","without_a_way":3,` +
				`"changes":[{"field":"mailboxes_here","was":false,"now":true},{"field":"mailboxes_said_by","now":"tenant"}]}`,
		}}, wrote)
	})
	t.Run("again, it answers the same and writes nothing", func(t *testing.T) {
		for _, tryOnly := range []bool{true, false} {
			got, err := b.SetMailboxes(byAlice, acme, domain.ID, true, tryOnly)
			require.NoError(t, err)
			assert.Equal(t, Marked{Domain: ofCompany, WithoutAWay: 3, Saved: !tryOnly}, got)
		}
		assert.Equal(t, ofCompany, row(t))
		b.quiet(t)
	})
	t.Run("the product says so too, and then it is its word", func(t *testing.T) {
		got, err := b.SetMailboxes(mailboxesService(ctx), acme, domain.ID, true, false)
		require.NoError(t, err)
		assert.Equal(t, Marked{Domain: marked(domain, identity.MailboxesByProduct), WithoutAWay: 3, Saved: true}, got)
		told, wrote := b.events.taken()
		assert.Len(t, told, 1)
		require.Len(t, wrote, 1)
		assert.Equal(t, ruleWrote{
			"domain_changed", acme, identity.Caller{Credential: "mail"}.By(), domain.ID,
			`{"action":"mailboxes_here","domain":"acme.test","said_by":"product","without_a_way":3,` +
				`"changes":[{"field":"mailboxes_said_by","was":"tenant","now":"product"}]}`,
		}, wrote[0])
	})
	t.Run("the company says so again, and it stays the product's word", func(t *testing.T) {
		got, err := b.SetMailboxes(byAlice, acme, domain.ID, true, false)
		require.NoError(t, err)
		assert.Equal(t, identity.MailboxesByProduct, got.Domain.MailboxesSaidBy)
		assert.Equal(t, got.Domain, row(t))
		b.quiet(t)
	})
	t.Run("the company does not take back what the product said", func(t *testing.T) {
		for _, tryOnly := range []bool{true, false} {
			_, err := b.SetMailboxes(byAlice, acme, domain.ID, false, tryOnly)
			ruleRefused(t, err, connect.CodePermissionDenied, refusal.MailboxesNotYours, "only the product")
		}
		assert.True(t, row(t).MailboxesHere)
		b.quiet(t)
	})
	t.Run("the product does, and the company's people come in by a code again", func(t *testing.T) {
		got, err := b.SetMailboxes(ruleStaff(ctx), acme, domain.ID, false, false)
		require.NoError(t, err)
		assert.Equal(t, 0, got.WithoutAWay)
		want := domain
		want.UpdatedAtMs = ruleNow
		assert.Equal(t, want, got.Domain)
		assert.Equal(t, want, row(t))
		told, wrote := b.events.taken()
		assert.Len(t, told, 1)
		require.NotEmpty(t, wrote)
		assert.Contains(t, wrote[0].Details, `"action":"mailboxes_elsewhere"`)
		assert.Len(t, wrote, 2, "the company is told that staff did it")
	})
	t.Run("nothing is kept where it cannot be told", func(t *testing.T) {
		before := row(t)
		b.faults.at = "domain.mailboxes_changed"
		defer func() { b.faults.at = "" }()
		_, err := b.SetMailboxes(byAlice, acme, domain.ID, true, false)
		require.ErrorIs(t, err, errRuleFault)
		assert.Equal(t, before, row(t))
		b.quiet(t)
	})
}

// Attack 4: what one company, one project or its mail service says is never of another's domain.
func TestServiceSetMailboxesOfAnother(t *testing.T) {
	t.Parallel()
	b, ctx := newRuleBench(t)
	byAlice, acme, domain := b.mailboxesAcme(ctx, t)
	beta := b.company(ctx, t, "beta")
	theirs := b.verified(ctx, t, beta, "beta.example")
	waits := b.verified(ctx, t, acme, "acme-soon.example", func(d *identity.Domain) { d.Status, d.VerifiedAtMs = domainPending, 0 })
	elsewhere := identity.WithProject(ctx, identity.Project{ID: "elsewhere", Ways: identity.ProjectOf(ctx).Ways})

	for name, test := range map[string]struct {
		ctx              context.Context
		tenantID, domain string
		code             connect.Code
		reason           refusal.Reason
	}{
		"an owner, of another company's":                 {byAlice, acme, theirs.ID, connect.CodeNotFound, refusal.DomainUnknown},
		"the mail service, of another company's":         {mailboxesService(ctx), acme, theirs.ID, connect.CodeNotFound, refusal.DomainUnknown},
		"the mail service of another project":            {mailboxesService(elsewhere), acme, domain.ID, connect.CodeNotFound, refusal.TenantUnknown},
		"the staff of another project":                   {ruleStaff(elsewhere), acme, domain.ID, connect.CodeNotFound, refusal.TenantUnknown},
		"one there is not":                               {byAlice, acme, "nothing", connect.CodeNotFound, refusal.DomainUnknown},
		"one that is not proved":                         {byAlice, acme, waits.ID, connect.CodeFailedPrecondition, refusal.DomainNotVerified},
		"one that is not proved, for the mail service":   {mailboxesService(ctx), acme, waits.ID, connect.CodeFailedPrecondition, refusal.DomainNotVerified},
		"the company there is not, for the mail service": {mailboxesService(ctx), "nothing", domain.ID, connect.CodeNotFound, refusal.TenantUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			before := b.everything(ctx, t)
			for _, here := range []bool{true, false} {
				for _, tryOnly := range []bool{true, false} {
					_, err := b.SetMailboxes(test.ctx, test.tenantID, test.domain, here, tryOnly)
					ruleRefused(t, err, test.code, test.reason, "")
				}
			}
			assert.Equal(t, before, b.everything(ctx, t))
			b.quiet(t)
		})
	}
	for _, d := range []identity.Domain{domain, theirs, waits} {
		row, err := b.d.Domains.ByID(ctx, d.ID)
		require.NoError(t, err)
		assert.Equal(t, d, *row)
	}
}

func TestServiceSetMailboxesShutsNobodyOut(t *testing.T) {
	t.Parallel()

	t.Run("no owner would come in any more", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, _ := b.acme(ctx, t)
		domain := mailboxesOnly(ctx, t, b.Service, acme)
		for name, by := range map[string]context.Context{"the owner": byAlice, "the staff": ruleStaff(ctx), "the mail service": mailboxesService(ctx)} {
			for _, tryOnly := range []bool{true, false} {
				_, err := b.SetMailboxes(by, acme, domain.ID, true, tryOnly)
				ruleRefused(t, err, connect.CodeFailedPrecondition, refusal.RuleNoOwnerLeft, "no owner")
				var refused *identity.Refusal
				require.ErrorAs(t, err, &refused)
				assert.Empty(t, refused.Missing, "%s: nothing they prove now would help", name)
			}
		}
		assert.Equal(t, domain, mailboxesOnly(ctx, t, b.Service, acme))
		b.quiet(t)
	})
	t.Run("another owner would, and whoever says so would not", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, domain := b.mailboxesAcme(ctx, t)
		bob := b.human(ctx, t, "bob", "bob@acme.test")
		b.joins(ctx, t, acme, bob, identity.RoleOwner)
		b.proves(ctx, t, bob, identity.WayEmailCode)
		byBob := ruleBy(ctx, bob)
		_, err := b.SetMailboxes(byBob, acme, domain.ID, true, false)
		ruleRefused(t, err, connect.CodeFailedPrecondition, refusal.RuleCallerShutOut, "without a code by mail first")
		var refused *identity.Refusal
		require.ErrorAs(t, err, &refused)
		assert.Contains(t, slices.Concat(refused.Missing...), identity.Need{Way: identity.WayPasskey, Add: true},
			"bob is in, and may add a passkey before the mark")

		// Where the company takes nothing that bob could add, nothing they do would help.
		b.keeps(ctx, t, acme, ruleMembers(`{"ways":["email_code","company"]}`))
		_, err = b.SetMailboxes(byBob, acme, domain.ID, true, false)
		ruleRefused(t, err, connect.CodeFailedPrecondition, refusal.RuleCallerShutOut, "you could not come in")
		refused = nil
		require.ErrorAs(t, err, &refused)
		assert.Empty(t, refused.Missing)
		b.quiet(t)

		got, err := b.SetMailboxes(byAlice, acme, domain.ID, true, false)
		require.NoError(t, err, "alice comes in by the company's own sign-in")
		assert.Equal(t, 1, got.WithoutAWay)
	})
	t.Run("whoever says so came in by a code, and has another way", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, alice := b.acme(ctx, t)
		b.signsIn(ctx, t, acme, "on", "")
		domain := mailboxesOnly(ctx, t, b.Service, acme)
		_, err := b.SetMailboxes(byAlice, acme, domain.ID, true, false)
		ruleRefused(t, err, connect.CodeFailedPrecondition, refusal.RuleCallerShutOut, "without a code by mail first")
		var refused *identity.Refusal
		require.ErrorAs(t, err, &refused)
		require.Len(t, refused.Missing, 1)
		require.NotEmpty(t, refused.Missing[0])
		for _, need := range refused.Missing[0] {
			assert.NotEqual(t, identity.WayEmailCode, need.Way)
		}

		b.proves(ctx, t, alice, identity.WayCompany)
		got, err := b.SetMailboxes(byAlice, acme, domain.ID, true, false)
		require.NoError(t, err, "the same request, once they proved what it asked for")
		assert.True(t, got.Domain.MailboxesHere)
	})
	t.Run("a company none of whose owners came in before loses nobody by it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		_, acme, _ := b.acme(ctx, t)
		b.keeps(ctx, t, acme, ruleMembers(`{"ways":["authenticator"],"two_steps":true}`))
		got, err := b.SetMailboxes(mailboxesService(ctx), acme, mailboxesOnly(ctx, t, b.Service, acme).ID, true, false)
		require.NoError(t, err)
		assert.Equal(t, 1, got.WithoutAWay)
	})
}

// mailboxesOnly returns the one domain a company has.
func mailboxesOnly(ctx context.Context, t *testing.T, s *Service, tenantID string) identity.Domain {
	t.Helper()
	rows, err := s.ListDomains(ctx, tenantID)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	return rows[0]
}

// Attack 1: once a domain is marked no reader of the company's rule finds a code by mail in it, and one that was proved
// before counts no more. An alias has a mark of its own.
func TestNoCodeProvesAnAddressOnAMarkedDomain(t *testing.T) {
	t.Parallel()
	b, ctx := newRuleBench(t)
	byAlice, acme, domain := b.mailboxesAcme(ctx, t)
	rows, err := b.ListDomains(ctx, acme)
	require.NoError(t, err)
	first := rows[0]
	if first.ID == domain.ID {
		first = rows[1]
	}
	alias := b.verified(ctx, t, acme, "acme-old.test", func(d *identity.Domain) { d.AliasOfDomainID = domain.ID })
	b.keeps(ctx, t, acme, func(rule *identity.TenantRule) {
		rule.AddressWays = []string{identity.WayEmailCode, identity.WayCompany}
	})
	bob := b.human(ctx, t, "bob", "bob@acme.test")
	b.joins(ctx, t, acme, bob, identity.RoleMember)
	b.proves(ctx, t, bob, identity.WayEmailCode)

	ways := func(name string) []string {
		t.Helper()
		at, err := b.Controller(ctx, name)
		require.NoError(t, err)
		require.NotNil(t, at)
		return at.Rule.AddressWays
	}
	comesIn := func() bool {
		t.Helper()
		v, err := b.d.Visitors.OfSession(ctx, bob.SID, acme)
		require.NoError(t, err)
		require.NotNil(t, v)
		return len(door.New().Company(*v)) == 0
	}
	both := []string{identity.WayEmailCode, identity.WayCompany}
	require.Equal(t, both, ways("acme.test"))
	require.True(t, comesIn(), "by the code they proved before")

	for _, c := range []struct {
		domain            identity.Domain
		here              bool
		main, alias, home []string
		in                bool
	}{
		{alias, true, both, []string{identity.WayCompany}, both, true},
		{domain, true, []string{identity.WayCompany}, []string{identity.WayCompany}, both, false},
		{alias, false, []string{identity.WayCompany}, both, both, false},
		{domain, false, both, both, both, true},
	} {
		_, err := b.SetMailboxes(byAlice, acme, c.domain.ID, c.here, false)
		require.NoError(t, err)
		assert.Equal(t, c.main, ways("acme.test"))
		assert.Equal(t, c.alias, ways("acme-old.test"))
		assert.Equal(t, c.home, ways(first.Domain), "another domain of the company's stays as it is")
		assert.Equal(t, c.in, comesIn())
	}
	kept, err := b.Of(ctx, acme)
	require.NoError(t, err)
	assert.Equal(t, both, kept.AddressWays, "the rule itself is not changed")
}

func TestServiceSetMailboxesAtOnce(t *testing.T) {
	t.Parallel()
	const rounds = 10
	b, ctx := newRuleBench(t, ruleConns)
	byAlice, acme, domain := b.mailboxesAcme(ctx, t)
	mark := func(by context.Context, here bool) func() error {
		return func() error {
			_, err := b.SetMailboxes(by, acme, domain.ID, here, false)
			return err
		}
	}
	for range rounds {
		for _, err := range ruleAtOnce(mark(byAlice, true), mark(byAlice, true), mark(byAlice, true)) {
			require.NoError(t, err)
		}
		told, wrote := b.events.taken()
		assert.Len(t, told, 1, "it is told once")
		assert.Len(t, wrote, 1, "and written down once")

		// The company takes its word back while the product gives its own. Whichever is first, the product's word stands.
		errs := ruleAtOnce(mark(byAlice, false), mark(mailboxesService(ctx), true))
		require.NoError(t, errs[1])
		if errs[0] != nil {
			ruleRefused(t, errs[0], connect.CodePermissionDenied, refusal.MailboxesNotYours, "")
		}
		row, err := b.d.Domains.ByID(ctx, domain.ID)
		require.NoError(t, err)
		assert.Equal(t, marked(domain, identity.MailboxesByProduct), *row)

		require.NoError(t, mark(ruleStaff(ctx), false)())
		b.events.taken()
	}

	t.Run("the domain is given up meanwhile", func(t *testing.T) {
		err := b.meanwhile(ctx, t, func(ctx context.Context) error {
			if _, err := b.Hold(ctx, acme); err != nil {
				return err
			}
			_, err := b.d.Domains.Delete(ctx, domain.ID)
			return err
		}, func(context.Context) error { return mark(byAlice, true)() })
		ruleRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown, "")
		b.quiet(t)
	})
}

func TestMayMark(t *testing.T) {
	t.Parallel()
	by := func(said string) *identity.Domain {
		return &identity.Domain{Status: domainVerified, MailboxesHere: said != "", MailboxesSaidBy: said}
	}
	owner, service := identity.Caller{UserID: "alice"}, identity.Caller{Credential: "mail"}
	for name, test := range map[string]struct {
		caller identity.Caller
		row    *identity.Domain
		here   bool
		reason refusal.Reason
	}{
		"none":                                   {owner, nil, true, refusal.DomainUnknown},
		"a failed one":                           {service, &identity.Domain{Status: domainFailed}, true, refusal.DomainNotVerified},
		"an owner marks":                         {owner, by(""), true, ""},
		"an owner takes back their own":          {owner, by(identity.MailboxesByTenant), false, ""},
		"an owner takes back the product's":      {owner, by(identity.MailboxesByProduct), false, refusal.MailboxesNotYours},
		"an owner says what the product said":    {owner, by(identity.MailboxesByProduct), true, ""},
		"an owner takes back what nobody said":   {owner, by(""), false, ""},
		"the mail service takes back its own":    {service, by(identity.MailboxesByProduct), false, ""},
		"the mail service takes back an owner's": {service, by(identity.MailboxesByTenant), false, ""},
		"the staff take back the product's":      {identity.Caller{UserID: "sam", Staff: true}, by(identity.MailboxesByProduct), false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := mayMark(test.caller, test.row, test.here)
			if test.reason == "" {
				require.NoError(t, err)
				return
			}
			var refused *identity.Refusal
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, test.reason, refused.Reason)
		})
	}
}

func TestWithMark(t *testing.T) {
	t.Parallel()
	v := identity.Visitor{
		Identifiers: []identity.Identifier{
			{ID: "work", Domain: "acme.example"}, {ID: "old", Domain: "acme.test"}, {ID: "provider", Kind: identity.KindProvider, Domain: "acme.test"},
		},
		MailboxesHere: map[string]bool{"work": true},
	}
	assert.Equal(t, map[string]bool{"work": true, "old": true, "provider": true}, withMark(v, identity.Domain{Domain: "acme.test"}, true).MailboxesHere)
	assert.Equal(t, map[string]bool{}, withMark(v, identity.Domain{Domain: "acme.example"}, false).MailboxesHere)
	assert.Equal(t, map[string]bool{"work": true}, v.MailboxesHere, "the visitor given stays as they were")
}
