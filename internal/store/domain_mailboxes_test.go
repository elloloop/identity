package store_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// domainMarked makes a row one whose mailboxes open with this login, as by says.
func domainMarked(by string) func(*identity.Domain) {
	return func(row *identity.Domain) { row.MailboxesHere, row.MailboxesSaidBy = true, by }
}

// domainGiven makes a row one that the product gave.
func domainGiven(row *identity.Domain) {
	domainProvedAt(9000)(row)
	domainMarked(identity.MailboxesByProduct)(row)
	row.VerificationMethod = "product"
}

func TestDomainsSetMailboxes(t *testing.T) {
	t.Parallel()
	const product, tenant = identity.MailboxesByProduct, identity.MailboxesByTenant
	for name, c := range map[string]struct {
		before func(*identity.Domain)
		here   bool
		by     string
		set    bool
		saidBy string
	}{
		"a company says so":              {before: func(*identity.Domain) {}, here: true, by: tenant, set: true, saidBy: tenant},
		"so already, by the same":        {before: domainMarked(tenant), here: true, by: tenant, saidBy: tenant},
		"the product says what they did": {before: domainMarked(tenant), here: true, by: product, set: true, saidBy: product},
		"taken back":                     {before: domainMarked(tenant), by: tenant, set: true},
		"never said, taken back":         {before: func(*identity.Domain) {}, by: product},
		"one that is only pending":       {before: func(row *identity.Domain) { row.Status, row.VerifiedAtMs = "pending", 0 }, here: true, by: tenant},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			domains, acme := store.NewDomains(db), domainTenant(ctx, t, db, "Acme")
			row := domainRow(ctx, acme, "acme.example", domainProvedAt(5000), c.before)
			other := domainRow(ctx, acme, "beta.example", domainProvedAt(5000))
			domainAdd(ctx, t, db, row, other)

			set, err := domains.SetMailboxes(ctx, row.ID, c.here, c.by, 7000)
			require.NoError(t, err)
			assert.Equal(t, c.set, set)
			want := row
			want.MailboxesHere, want.MailboxesSaidBy = c.saidBy != "", c.saidBy
			if c.set {
				want.UpdatedAtMs = 7000
			}
			assert.Equal(t, want, domainRead(ctx, t, db, row.ID))
			assert.Equal(t, other, domainRead(ctx, t, db, other.ID), "the company's other domain")
		})
	}

	t.Run("one of another project", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		row := domainRow(ctx, domainTenant(ctx, t, db, "Acme"), "acme.example", domainProvedAt(5000))
		domainAdd(ctx, t, db, row)

		set, err := store.NewDomains(db).SetMailboxes(storetest.Project(t, db), row.ID, true, tenant, 7000)
		require.NoError(t, err)
		assert.False(t, set)
		assert.Equal(t, row, domainRead(ctx, t, db, row.ID))
	})
}

func TestTheMarkOfADomain(t *testing.T) {
	t.Parallel()

	t.Run("a mail goes to the name that was typed", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		domains, acme := store.NewDomains(db), domainTenant(ctx, t, db, "Acme")
		main := domainRow(ctx, acme, "acme.example", domainProvedAt(5000), domainMarked(identity.MailboxesByTenant))
		alias := domainRow(ctx, acme, "acme.test", domainProvedAt(6000), domainFor(main))
		domainAdd(ctx, t, db, main, alias)

		for name, here := range map[string]bool{main.Domain: true, alias.Domain: false} {
			control, err := domains.Control(ctx, name)
			require.NoError(t, err)
			assert.Equal(t, main, control.Domain)
			assert.Equal(t, here, control.NameMailboxesHere, name)
		}

		_, err := domains.SetMailboxes(ctx, main.ID, false, "", 7000)
		require.NoError(t, err)
		_, err = domains.SetMailboxes(ctx, alias.ID, true, identity.MailboxesByTenant, 7000)
		require.NoError(t, err)
		for name, here := range map[string]bool{main.Domain: false, alias.Domain: true} {
			control, err := domains.Control(ctx, name)
			require.NoError(t, err)
			assert.Equal(t, here, control.NameMailboxesHere, name)
		}
	})

	t.Run("goes with the domain, and does not come back", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		domains := store.NewDomains(db)
		row := domainRow(ctx, domainTenant(ctx, t, db, "Acme"), "acme.example", domainProvedAt(5000), domainMarked(identity.MailboxesByProduct))
		domainAdd(ctx, t, db, row)

		moved, err := domains.SetState(ctx, row.ID, "verified", store.DomainState{Status: "failed", Method: "dns_txt", AtMs: 6000})
		require.NoError(t, err)
		require.True(t, moved)
		moved, err = domains.SetState(ctx, row.ID, "failed", store.DomainState{Status: "verified", Method: "dns_txt", VerifiedAtMs: 7000, AtMs: 7000})
		require.NoError(t, err)
		require.True(t, moved)
		after := domainRead(ctx, t, db, row.ID)
		assert.False(t, after.MailboxesHere)
		assert.Empty(t, after.MailboxesSaidBy)
	})
}

func TestProjectsDomainsUnder(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	projects := store.NewProjects(db)
	acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
	elsewhere := storetest.Project(t, db)
	domainAdd(ctx, t, db,
		domainRow(ctx, acme, "acme.mail.example", domainGiven),
		domainRow(ctx, beta, "beta.mail.example", domainGiven),
		domainRow(ctx, beta, "beta.post.example", domainGiven),
		domainRow(ctx, acme, "Deep.Own.Post.example", domainProvedAt(9000)),
		domainRow(ctx, acme, "webmail.example", domainProvedAt(9000)),
		domainRow(ctx, acme, "mail_example", domainProvedAt(9000)),
		domainRow(ctx, acme, "pending.mail.example"),
	)
	domainAdd(elsewhere, t, db, domainRow(elsewhere, domainTenant(elsewhere, t, db, "Else"), "else.mail.example", domainGiven))

	for name, c := range map[string]struct {
		names       []string
		given, held int
	}{
		"nothing":                       {},
		"what the product gave":         {names: []string{"mail.example"}, given: 2},
		"what a company proved beneath": {names: []string{"post.example"}, given: 1, held: 1},
		"both, each once":               {names: []string{"mail.example", "post.example", "own.post.example"}, given: 3, held: 1},
		"the name itself":               {names: []string{"webmail.example"}, held: 1},
		"a name the product gave":       {names: []string{"acme.mail.example"}, given: 1, held: 1},
		"a name that ends alike":        {names: []string{"l.example"}},
		"a sign that stands for any":    {names: []string{"mail%"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			given, held, err := projects.DomainsUnder(ctx, c.names...)
			require.NoError(t, err)
			assert.Equal(t, c.given, given, "given by the product")
			assert.Equal(t, c.held, held, "a company's, and no other's to give")
		})
	}
}

func TestVisitorsMailboxesHere(t *testing.T) {
	t.Parallel()
	s := visitorSeeds(t)
	domains, acme, alice := store.NewDomains(s.db), s.company("Acme", "claimed"), s.account()
	main := s.domain(acme, "acme.example", "", 5000)
	alias := s.domain(acme, "acme.test", main, 6000)
	onMain, onAlias := s.address(alice, "alice@acme.example", "acme.example"), s.address(alice, "alice@acme.test", "acme.test")
	s.address(alice, "alice@example.com", "example.com")
	sid := s.session(alice)

	assert.Equal(t, map[string]bool{}, s.at(sid, "").MailboxesHere)
	for _, c := range []struct {
		domain string
		here   bool
		want   map[string]bool
	}{
		{alias, true, map[string]bool{onAlias: true}},
		{main, true, map[string]bool{onAlias: true, onMain: true}},
		{alias, false, map[string]bool{onMain: true}},
	} {
		_, err := domains.SetMailboxes(s.ctx, c.domain, c.here, identity.MailboxesByTenant, 7000)
		require.NoError(t, err)
		assert.Equal(t, c.want, s.at(sid, "").MailboxesHere)
	}
}
