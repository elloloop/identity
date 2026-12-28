package tenant

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// newGivenBench is a bench whose project gives companies names under post.example and under eu.post.example. by is ctx
// for a call of its mail service.
func newGivenBench(t *testing.T) (b *domainsBench, ctx, by context.Context) {
	t.Helper()
	b, ctx = newDomainsBench(t, domainsConns)
	ctx = domainsWays(ctx, func(ways *identity.ProjectWays) { ways.MailDomains = []string{"post.example", "eu.post.example"} })
	return b, ctx, mailboxesService(ctx)
}

// givenRow is a domain as the mail service gives it.
func givenRow(ctx context.Context, id, tenantID, name string) identity.Domain {
	return identity.Domain{
		ID: id, ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Domain: name, VerificationMethod: byProduct,
		Status: domainVerified, CreatedAtMs: domainsNow, UpdatedAtMs: domainsNow, VerifiedAtMs: domainsNow,
		MailboxesHere: true, MailboxesSaidBy: identity.MailboxesByProduct,
	}
}

func TestServiceGiveDomain(t *testing.T) {
	t.Parallel()
	b, ctx, by := newGivenBench(t)
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")

	t.Run("verified at once, and its mailboxes open with this login", func(t *testing.T) {
		added, err := b.AddDomain(by, acme, "  ACME.Post.Example. ", " Product ")
		require.NoError(t, err)
		want := givenRow(ctx, added.Domain.ID, acme, "acme.post.example")
		assert.Equal(t, Added{Domain: want}, added, "it has no record to publish")
		assert.Equal(t, want, b.row(ctx, t, want.ID))
		assert.Equal(t, []string{
			domainsTold("domain.verified", want), domainsWrote(want, `{"action":"given","domain":"acme.post.example"}`),
		}, b.events.taken())
		assert.Zero(t, b.records.questions(), "no name server is asked")
		assert.Zero(t, b.attempts(ctx, t, acme), "so nothing is counted")
		assert.Len(t, b.attached.taken(), 1, "the logins that others attached with an address there go")
	})
	t.Run("one the company has already", func(t *testing.T) {
		_, err := b.AddDomain(by, acme, "acme.post.example", byProduct)
		domainsRefused(t, err, connect.CodeAlreadyExists, refusal.DomainAlreadyAdded)
		assert.Empty(t, b.events.taken())
	})
	t.Run("one another company has", func(t *testing.T) {
		_, err := b.AddDomain(by, beta, "acme.post.example", byProduct)
		domainsRefused(t, err, connect.CodeAlreadyExists, refusal.DomainElsewhere)
		assert.Empty(t, b.events.taken())
	})
	t.Run("a claim of the company's own from before becomes it", func(t *testing.T) {
		claim := b.has(ctx, t, acme, "older.post.example", domainFailed)
		b.has(ctx, t, beta, "older.post.example", domainPending)
		added, err := b.AddDomain(by, acme, "older.post.example", byProduct)
		require.NoError(t, err)
		want := givenRow(ctx, claim.ID, acme, "older.post.example")
		want.CreatedAtMs = claim.CreatedAtMs
		assert.Equal(t, want, added.Domain)
		assert.Equal(t, want, b.row(ctx, t, claim.ID))
		b.events.taken()
	})
	t.Run("under the nearest of two that are listed", func(t *testing.T) {
		added, err := b.AddDomain(by, beta, "beta.eu.post.example", byProduct)
		require.NoError(t, err)
		assert.Equal(t, "beta.eu.post.example", added.Domain.Domain)
		b.events.taken()
	})
	t.Run("a company there is not", func(t *testing.T) {
		_, err := b.AddDomain(by, "nothing", "gamma.post.example", byProduct)
		domainsRefused(t, err, connect.CodeNotFound, refusal.TenantUnknown)
	})
	t.Run("the domain is listed no more since the call began", func(t *testing.T) {
		b.projects.change = func(ways *identity.ProjectWays) { ways.MailDomains = nil }
		defer func() { b.projects.change = nil }()
		_, err := b.AddDomain(by, acme, "late.post.example", byProduct)
		domainsRefused(t, err, connect.CodePermissionDenied, refusal.DomainOfTheProduct)
	})
	t.Run("nothing is kept where the settings cannot be held", func(t *testing.T) {
		b.projects.err = errDomainsFault
		defer func() { b.projects.err = nil }()
		_, err := b.AddDomain(by, acme, "late.post.example", byProduct)
		require.ErrorIs(t, err, errDomainsFault)
	})
	rows, err := b.ListDomains(ctx, acme)
	require.NoError(t, err)
	assert.Len(t, rows, 2)
}

// Attack 4: the mail service makes no domain but one part directly under a listed one, however the name is written.
func TestServiceGiveDomainNoOther(t *testing.T) {
	t.Parallel()
	b, ctx, by := newGivenBench(t)
	acme := b.company(ctx, t, "Acme")
	elsewhere := identity.WithProject(by, identity.Project{ID: "elsewhere", Ways: identity.ProjectOf(ctx).Ways})

	for name, test := range map[string]struct {
		ctx            context.Context
		domain, method string
		code           connect.Code
		reason         refusal.Reason
	}{
		"a listed one itself":               {by, "post.example", byProduct, connect.CodePermissionDenied, refusal.DomainOfTheProduct},
		"a listed one under another":        {by, "eu.post.example", byProduct, connect.CodePermissionDenied, refusal.DomainOfTheProduct},
		"a listed one in capitals":          {by, "EU.POST.EXAMPLE", byProduct, connect.CodePermissionDenied, refusal.DomainOfTheProduct},
		"two parts under one":               {by, "a.b.post.example", byProduct, connect.CodePermissionDenied, refusal.DomainOfTheProduct},
		"a company's own domain":            {by, "acme.example", byProduct, connect.CodePermissionDenied, refusal.DomainOfTheProduct},
		"one that only ends like it":        {by, "acme-post.example", byProduct, connect.CodePermissionDenied, refusal.DomainOfTheProduct},
		"one with it in the middle":         {by, "post.example.com", byProduct, connect.CodePermissionDenied, refusal.DomainOfTheProduct},
		"its parent":                        {by, "example.com", byProduct, connect.CodePermissionDenied, refusal.DomainOfTheProduct},
		"nothing before the dot":            {by, ".post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"an empty part":                     {by, "acme..post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"an address":                        {by, "alice@post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"an address on one":                 {by, "alice@acme.post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"with a space":                      {by, "ac me.post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"with an underscore":                {by, "_dmarc.post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"with a dash before it":             {by, "-acme.post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"every name at once":                {by, "*.post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"with a port":                       {by, "acme.post.example:25", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"a part that is too long":           {by, strings.Repeat("a", 64) + ".post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"none":                              {by, "", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"a name of the product's servers":   {by, "mail.post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"the same in capitals":              {by, "MAIL.post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"the same in wide letters":          {by, "ｍａｉｌ.post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"the same with a dash":              {by, "auto-discover.post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"www":                               {by, "www.post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"smtp":                              {by, "smtp.post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"mx":                                {by, "mx.post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"the second of its servers":         {by, "mx-2.post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"a name that speaks for the domain": {by, "postmaster.post.example", byProduct, connect.CodeInvalidArgument, refusal.DomainInvalid},
		"by a record":                       {by, "acme.post.example", byDNS, connect.CodeInvalidArgument, refusal.DomainMethodNotOffered},
		"by no method":                      {by, "acme.post.example", "", connect.CodeInvalidArgument, refusal.DomainMethodNotOffered},
		"by its staff":                      {by, "acme.post.example", byStaff, connect.CodeInvalidArgument, refusal.DomainMethodNotOffered},
		"for a company of another project":  {elsewhere, "acme.post.example", byProduct, connect.CodeNotFound, refusal.TenantUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := b.AddDomain(test.ctx, acme, test.domain, test.method)
			domainsRefused(t, err, test.code, test.reason)
		})
	}
	rows, err := b.ListDomains(ctx, acme)
	require.NoError(t, err)
	assert.Empty(t, rows)
	assert.Empty(t, b.events.taken())
	require.NoError(t, mayGive(by, "acme24.post.example"), "a number alone makes it no server")
}

// Attack 4: nobody but the mail service makes, proves, renames or gives up a domain under the product's own.
func TestADomainOfTheProductIsNobodysToClaim(t *testing.T) {
	t.Parallel()
	b, ctx, by := newGivenBench(t)
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
	added, err := b.AddDomain(by, acme, "acme.post.example", byProduct)
	require.NoError(t, err)
	given := added.Domain
	own := b.has(ctx, t, acme, "acme.example", domainVerified)
	b.events.taken()
	callers := map[string]context.Context{"an owner": ctx, "the staff": domainsStaff(ctx)}
	refused := func(t *testing.T, err error) {
		t.Helper()
		domainsRefused(t, err, connect.CodePermissionDenied, refusal.DomainOfTheProduct)
	}

	for who, ctx := range callers {
		t.Run(who+" adds one", func(t *testing.T) {
			for _, name := range []string{"post.example", "beta.post.example", "BETA.Post.Example.", "a.b.post.example", "acme.post.example"} {
				_, err := b.AddDomain(ctx, beta, name, byDNS)
				refused(t, err)
			}
		})
		t.Run(who+" proves a claim from before it was listed", func(t *testing.T) {
			claim := b.has(ctx, t, beta, "claimed.post.example", domainPending)
			b.publishes(claim)
			_, err := b.CheckDomain(ctx, claim.ID)
			refused(t, err)
			assert.Equal(t, claim, b.row(ctx, t, claim.ID))
			taken, err := b.RemoveDomain(ctx, beta, claim.ID)
			require.NoError(t, err, "a claim that is not proved is the company's to give up")
			assert.Zero(t, taken)
			b.events.taken()
		})
		t.Run(who+" proves one while it is listed", func(t *testing.T) {
			claim := b.has(ctx, t, beta, "beta.example", domainPending)
			b.publishes(claim)
			b.projects.change = func(ways *identity.ProjectWays) { ways.MailDomains = append(ways.MailDomains, "beta.example") }
			defer func() { b.projects.change = nil }()
			_, err := b.CheckDomain(ctx, claim.ID)
			refused(t, err)
			assert.Equal(t, claim, b.row(ctx, t, claim.ID))
			_, err = b.d.Domains.Delete(ctx, claim.ID)
			require.NoError(t, err)
		})
		t.Run(who+" makes it another name of the company's, or the company's another name of it", func(t *testing.T) {
			_, err := b.SetAlias(ctx, given.ID, own.ID, false)
			refused(t, err)
			_, err = b.SetAlias(ctx, own.ID, given.ID, false)
			refused(t, err)
		})
		t.Run(who+" gives it up", func(t *testing.T) {
			_, err := b.RemoveDomain(ctx, acme, given.ID)
			refused(t, err)
		})
	}
	assert.Equal(t, given, b.row(ctx, t, given.ID))
	assert.Equal(t, own, b.row(ctx, t, own.ID))
	assert.Empty(t, b.events.taken())

	t.Run("the mail service gives up no other", func(t *testing.T) {
		_, err := b.RemoveDomain(by, acme, own.ID)
		refused(t, err)
		_, err = b.RemoveDomain(by, beta, given.ID)
		domainsRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown)
		elsewhere := identity.WithProject(by, identity.Project{ID: "elsewhere", Ways: identity.ProjectOf(ctx).Ways})
		_, err = b.RemoveDomain(elsewhere, acme, given.ID)
		domainsRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown)
		assert.Equal(t, own, b.row(ctx, t, own.ID))
		assert.Equal(t, given, b.row(ctx, t, given.ID))
	})
	t.Run("the mail service gives up the one it gave, and gives it to another", func(t *testing.T) {
		b.person(ctx, t, "bob", "bob@acme.post.example")
		taken, err := b.RemoveDomain(by, acme, given.ID)
		require.NoError(t, err)
		assert.Equal(t, 1, taken)
		again, err := b.RemoveDomain(by, acme, given.ID)
		require.NoError(t, err)
		assert.Equal(t, taken, again, "sent again, it answers as before")
		next, err := b.AddDomain(by, beta, "acme.post.example", byProduct)
		require.NoError(t, err)
		assert.Equal(t, beta, next.Domain.TenantID)
	})
}

func TestServiceGiveDomainAtOnce(t *testing.T) {
	t.Parallel()
	const rounds = 10
	b, ctx, by := newGivenBench(t)
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
	give := func(tenantID, name string) func() error {
		return func() error {
			_, err := b.AddDomain(by, tenantID, name, byProduct)
			return err
		}
	}
	for i := range rounds {
		name := string(rune('a'+i)) + "1.post.example"
		var given int
		for _, err := range domainsAtOnce(give(acme, name), give(beta, name), give(acme, name)) {
			if err == nil {
				given++
				continue
			}
			var refused *identity.Refusal
			require.ErrorAs(t, err, &refused)
			assert.Contains(t, []refusal.Reason{refusal.DomainElsewhere, refusal.DomainAlreadyAdded}, refused.Reason)
		}
		assert.Equal(t, 1, given, "one company has it, once")
		assert.Len(t, b.events.taken(), 2, "and it is told and written down once")
	}

	t.Run("a call waits while somebody saves the settings", func(t *testing.T) {
		err := b.meanwhile(ctx, t, func(ctx context.Context) error {
			_, err := b.db.Exec(ctx, `SELECT 1 FROM projects WHERE id = $1 FOR UPDATE`, identity.ProjectOf(ctx).ID)
			return err
		}, func(context.Context) error { return give(acme, "waits.post.example")() })
		require.NoError(t, err)
	})
}

// The promise that a domain's mailboxes open with this login is the company's that has it. Whoever has the domain next
// starts without it, and so does the company itself where it adds the domain again.
func TestTheMarkGoesWithTheDomain(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
	here := func(row *identity.Domain) { row.MailboxesHere, row.MailboxesSaidBy = true, identity.MailboxesByTenant }
	unmarked := func(t *testing.T, domainID string) {
		t.Helper()
		row := b.row(ctx, t, domainID)
		assert.False(t, row.MailboxesHere, "the mailboxes on %s of %s", row.Domain, row.TenantID)
		assert.Empty(t, row.MailboxesSaidBy)
	}

	t.Run("another company proves it", func(t *testing.T) {
		theirs := b.has(ctx, t, acme, "moves.example", domainVerified, here)
		ours := b.has(ctx, t, beta, "moves.example", domainPending)
		b.publishes(ours)
		_, err := b.CheckDomain(ctx, ours.ID)
		require.NoError(t, err)
		unmarked(t, ours.ID)
		unmarked(t, theirs.ID)
		to, err := b.Controller(ctx, "moves.example")
		require.NoError(t, err)
		require.NotNil(t, to)
		assert.Equal(t, beta, to.TenantID)
		assert.False(t, to.MailboxesHere)

		b.publishes(b.row(ctx, t, theirs.ID))
		got, err := b.CheckDomain(ctx, theirs.ID)
		require.NoError(t, err, "and when it comes back, the promise does not")
		assert.Equal(t, domainVerified, got.Status)
		unmarked(t, theirs.ID)
	})
	t.Run("the company gives it up and adds it again", func(t *testing.T) {
		row := b.has(ctx, t, acme, "again.example", domainVerified, here)
		_, err := b.RemoveDomain(ctx, acme, row.ID)
		require.NoError(t, err)
		added, err := b.AddDomain(ctx, acme, "again.example", byDNS)
		require.NoError(t, err)
		b.publishes(added.Domain)
		_, err = b.CheckDomain(ctx, added.Domain.ID)
		require.NoError(t, err)
		unmarked(t, added.Domain.ID)
	})
	t.Run("an alias keeps its own, also where it becomes the main one", func(t *testing.T) {
		main := b.has(ctx, t, acme, "main.example", domainVerified)
		old := b.has(ctx, t, acme, "main-old.example", domainVerified, here)
		for _, swap := range []bool{false, true} {
			_, err := b.SetAlias(ctx, old.ID, main.ID, swap)
			require.NoError(t, err)
			unmarked(t, main.ID)
			row := b.row(ctx, t, old.ID)
			assert.True(t, row.MailboxesHere)
			assert.Equal(t, identity.MailboxesByTenant, row.MailboxesSaidBy)
		}
	})
}

func TestMayGiveUp(t *testing.T) {
	t.Parallel()
	given, own := identity.Domain{VerificationMethod: byProduct}, identity.Domain{VerificationMethod: byDNS}
	service, staff, operator := identity.Caller{Credential: "mail"}, identity.Caller{UserID: "sam", Staff: true}, identity.Caller{Credential: "tool", Staff: true}
	for name, test := range map[string]struct {
		by     identity.Caller
		domain identity.Domain
		may    bool
	}{
		"the mail service, one it gave":          {service, given, true},
		"the mail service, another":              {service, own, false},
		"an owner, one the mail service gave":    {identity.Caller{UserID: "alice"}, given, false},
		"an owner, their own":                    {identity.Caller{UserID: "alice"}, own, true},
		"the staff, one the mail service gave":   {staff, given, false},
		"the staff, another":                     {staff, own, true},
		"a tool of the staff's, a given one":     {operator, given, false},
		"a tool of the staff's, a company's own": {operator, own, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := mayGiveUp(test.by, test.domain)
			if test.may {
				require.NoError(t, err)
				return
			}
			domainsRefused(t, err, connect.CodePermissionDenied, refusal.DomainOfTheProduct)
		})
	}
}
