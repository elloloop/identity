package tenant

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// keptWaiting keeps which addresses were settled for whoever waited for one.
type keptWaiting struct {
	identity.Waiting
	faults  *ruleFaults
	arrived []string
}

func (w *keptWaiting) Arrived(_ context.Context, tenantID string, address identity.Name) error {
	w.arrived = append(w.arrived, tenantID+" "+address.Value)
	return w.faults.of("arrived")
}

// newKeptBench is the bench of a company's addresses with its invitations, and with who waits for an address.
func newKeptBench(t *testing.T) (*addressesBench, *keptWaiting, context.Context) {
	t.Helper()
	b, ctx := newAddressesBench(t)
	waiting := &keptWaiting{faults: b.faults}
	b.d.Invitations, b.d.Waiting = store.NewTenantInvitations(b.db), waiting
	return b, waiting, ctx
}

// keptLines returns what a page says of each address, with the note of one that is kept.
func keptLines(ctx context.Context, rows []Address) []string {
	said := addressesSaid(ctx, rows)
	for i, row := range rows {
		if row.Kept {
			said[i] = strings.TrimSpace(row.Address + " kept " + row.Note)
		}
	}
	return said
}

func TestServiceKeepAddress(t *testing.T) {
	t.Parallel()

	t.Run("nobody gets it, and the company's invitations to it end", func(t *testing.T) {
		t.Parallel()
		b, _, ctx := newKeptBench(t)
		byAlice, acme, _ := b.acme(ctx, t)
		main, err := b.d.Domains.Verified(ctx, "acme.example")
		require.NoError(t, err)
		b.verified(ctx, t, acme, "acme.test", func(row *identity.Domain) { row.AliasOfDomainID = main.ID })
		beta := b.company(ctx, t, "beta", "beta.example")
		projectID := identity.ProjectOf(ctx).ID
		open := func(name, tenantID, address, delivery string) {
			t.Helper()
			require.NoError(t, b.d.Invitations.Insert(ctx, identity.TenantInvitation{
				ID: projectID + name, ProjectID: projectID, TenantID: tenantID, TokenHash: "hash-of-" + projectID + name, Email: address,
				DeliveryEmail: delivery, Role: identity.RoleMember, Status: "pending", ExpiresAtMs: ruleNow + 1000, CreatedAtMs: ruleNow,
			}))
		}
		open("to it", acme, "help@acme.example", "")
		open("to its other name", acme, "help@acme.test", "")
		open("a link that went there", acme, "new@acme.example", "help@acme.example")
		open("to another", acme, "helga@acme.example", "")
		open("another company's", beta, "help@acme.example", "")

		got, err := b.KeepAddress(byAlice, acme, "Help+desk@acme.test", "  The desk ")
		require.NoError(t, err)
		assert.True(t, got.Kept)
		assert.Equal(t, "The desk", got.Note)
		assert.Equal(t, "help@acme.example", got.Address)
		assert.Equal(t, []string{"help@acme.test"}, got.Also)
		assert.Empty(t, got.UserID)
		told, wrote := b.events.taken()
		assert.Empty(t, told)
		assert.Equal(t, []ruleWrote{{"address_kept", acme, identity.CallerOf(byAlice).UserID, main.ID, `{"action":"kept"}`}}, wrote)

		assert.Equal(t, []string{
			"a link that went there revoked", "another company's pending", "to another pending", "to it revoked", "to its other name revoked",
		}, b.reads(ctx, t, `SELECT substr(id, length($1) + 1) || ' ' || status FROM tenant_invitations WHERE project_id = $1 ORDER BY 1`))

		bob := b.human(ctx, t, "bob", "bob@example.com")
		b.joins(ctx, t, acme, bob, identity.RoleMember)
		for _, address := range []string{"help@acme.example", "help@acme.test"} {
			_, err = b.GiveAddress(byAlice, acme, bob.ID, address, false)
			makingRefused(t, err, connect.CodeFailedPrecondition, refusal.AddressKept)
		}

		before := b.rows(ctx, t)
		same, err := b.KeepAddress(byAlice, acme, "help@acme.example", "The desk")
		require.NoError(t, err)
		assert.Equal(t, got, same)
		assert.Equal(t, before, b.rows(ctx, t))
		_, wrote = b.events.taken()
		assert.Empty(t, wrote, "nothing changed")
	})

	t.Run("by the product's staff, who are not named to the company", func(t *testing.T) {
		t.Parallel()
		b, _, ctx := newKeptBench(t)
		_, acme, _ := b.acme(ctx, t)
		main, err := b.d.Domains.Verified(ctx, "acme.example")
		require.NoError(t, err)
		_, err = b.KeepAddress(ruleStaff(ctx), acme, "help@acme.example", "")
		require.NoError(t, err)
		_, wrote := b.events.taken()
		assert.Equal(t, []ruleWrote{
			{"address_kept", acme, "staff", main.ID, `{"action":"kept","reason":"they called us"}`},
			{"staff_change", acme, "staff", main.ID, `{"what":"address_kept","reason":"they called us"}`},
		}, wrote)
		assert.Equal(t, []string{""}, b.reads(ctx, t, `SELECT kept_by FROM kept_addresses WHERE project_id = $1`))
	})

	t.Run("refused, and nothing is written", func(t *testing.T) {
		t.Parallel()
		b, _, ctx := newKeptBench(t)
		byAlice, acme, _ := b.acme(ctx, t)
		b.verified(ctx, t, acme, "soon.example", func(row *identity.Domain) { row.Status, row.VerifiedAtMs = domainPending, 0 })
		b.company(ctx, t, "beta", "beta.example")
		before := b.rows(ctx, t)
		for name, test := range map[string]struct {
			tenantID, typed, note string
			code                  connect.Code
			reason                refusal.Reason
		}{
			"somebody has it":              {acme, "alice@acme.example", "", connect.CodeAlreadyExists, refusal.AddressHeld},
			"on another company's domain":  {acme, "help@beta.example", "", connect.CodeFailedPrecondition, refusal.AddressNotOurs},
			"on a domain that waits":       {acme, "help@soon.example", "", connect.CodeFailedPrecondition, refusal.AddressNotOurs},
			"no address":                   {acme, "help", "", connect.CodeInvalidArgument, refusal.IdentifierInvalid},
			"a note of two lines":          {acme, "help@acme.example", "The\ndesk", connect.CodeInvalidArgument, refusal.TenantRequestInvalid},
			"a note that is too long":      {acme, "help@acme.example", strings.Repeat("ö", 201), connect.CodeInvalidArgument, refusal.TenantRequestInvalid},
			"a note that turns itself":     {acme, "help@acme.example", "The \u202edesk", connect.CodeInvalidArgument, refusal.TenantRequestInvalid},
			"a note with something hidden": {acme, "help@acme.example", "The\u200b desk", connect.CodeInvalidArgument, refusal.TenantRequestInvalid},
		} {
			_, err := b.KeepAddress(byAlice, test.tenantID, test.typed, test.note)
			t.Run(name, func(t *testing.T) { makingRefused(t, err, test.code, test.reason) })
			assert.Equal(t, before, b.rows(ctx, t), name)
			assert.Empty(t, b.reads(ctx, t, `SELECT address FROM kept_addresses WHERE project_id = $1`), name)
			b.quiet(t)
		}
		got, err := b.KeepAddress(byAlice, acme, "help@acme.example", strings.Repeat("ö", 200))
		require.NoError(t, err)
		assert.Equal(t, strings.Repeat("ö", 200), got.Note)
	})

	t.Run("all or nothing", func(t *testing.T) {
		t.Parallel()
		b, _, ctx := newKeptBench(t)
		byAlice, acme, _ := b.acme(ctx, t)
		b.faults.at = "address_kept"
		_, err := b.KeepAddress(byAlice, acme, "help@acme.example", "")
		require.ErrorIs(t, err, errRuleFault)
		assert.Empty(t, b.reads(ctx, t, `SELECT address FROM kept_addresses WHERE project_id = $1`))
	})

	t.Run("one of two at once has it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAddressesBench(t, ruleConns)
		b.d.Invitations = store.NewTenantInvitations(b.db)
		byAlice, acme, _ := b.acme(ctx, t)
		bob := b.human(ctx, t, "bob", "bob@example.com")
		b.joins(ctx, t, acme, bob, identity.RoleMember)
		errs := ruleAtOnce(
			func() error { _, err := b.KeepAddress(byAlice, acme, "help@acme.example", ""); return err },
			func() error { _, err := b.GiveAddress(byAlice, acme, bob.ID, "help@acme.example", false); return err },
		)
		kept := len(b.reads(ctx, t, `SELECT address FROM kept_addresses WHERE project_id = $1`))
		given := len(b.reads(ctx, t, `SELECT address FROM identifiers WHERE project_id = $1 AND value = 'help@acme.example'`))
		assert.Equal(t, 1, kept+given)
		if kept == 1 {
			require.NoError(t, errs[0])
			makingRefused(t, errs[1], connect.CodeFailedPrecondition, refusal.AddressKept)
			return
		}
		require.NoError(t, errs[1])
		makingRefused(t, errs[0], connect.CodeAlreadyExists, refusal.AddressHeld)
	})
}

func TestServiceFreeAddress(t *testing.T) {
	t.Parallel()
	b, waiting, ctx := newKeptBench(t)
	byAlice, acme, _ := b.acme(ctx, t)
	beta := b.company(ctx, t, "beta", "beta.example")
	main, err := b.d.Domains.Verified(ctx, "acme.example")
	require.NoError(t, err)
	_, err = b.KeepAddress(byAlice, acme, "help@acme.example", "")
	require.NoError(t, err)
	b.events.taken()
	kept := func() []string { return b.reads(ctx, t, `SELECT address FROM kept_addresses WHERE project_id = $1`) }

	for name, asks := range map[string]struct{ tenantID, typed string }{
		"another company's":     {beta, "help@acme.example"},
		"one that somebody has": {acme, "alice@acme.example"},
		"one nobody keeps":      {acme, "sales@acme.example"},
	} {
		require.NoError(t, b.FreeAddress(byAlice, asks.tenantID, asks.typed), name)
		assert.Equal(t, []string{"help@acme.example"}, kept(), name)
		b.quiet(t)
	}
	assert.Empty(t, waiting.arrived)

	b.faults.at = "arrived"
	require.ErrorIs(t, b.FreeAddress(byAlice, acme, "help@acme.example"), errRuleFault)
	assert.Equal(t, []string{"help@acme.example"}, kept(), "all or nothing")
	b.faults.at = ""
	waiting.arrived = nil
	b.events.taken()

	require.NoError(t, b.FreeAddress(ruleStaff(ctx), acme, "Help+me@acme.example"))
	assert.Empty(t, kept())
	assert.Equal(t, []string{acme + " help@acme.example"}, waiting.arrived)
	_, wrote := b.events.taken()
	assert.Equal(t, []ruleWrote{
		{"address_kept", acme, "staff", main.ID, `{"action":"freed","reason":"they called us"}`},
		{"staff_change", acme, "staff", main.ID, `{"what":"address_freed","reason":"they called us"}`},
	}, wrote)
}

func TestServiceListAddressesWithThoseThatAreKept(t *testing.T) {
	t.Parallel()
	b, _, ctx := newKeptBench(t)
	byAlice, acme, _ := b.acme(ctx, t)
	b.belongs(ctx, t, acme, "bob", identity.RoleMember)
	for _, address := range []string{"zoo@acme.example", "help@acme.example"} {
		_, err := b.KeepAddress(byAlice, acme, address, "The desk")
		require.NoError(t, err)
	}
	other := b.company(ctx, t, "beta", "beta.example")
	_, err := b.KeepAddress(byAlice, other, "help@beta.example", "")
	require.NoError(t, err)
	want := []string{
		"help@acme.example kept The desk", "zoo@acme.example kept The desk", "alice@acme.example alice member", "bob@acme.example bob member",
	}
	for limit := 1; limit <= len(want)+1; limit++ {
		var said []string
		cursor := ""
		for range len(want) + 1 {
			page, next, err := b.ListAddresses(ctx, acme, cursor, limit)
			require.NoError(t, err)
			assert.LessOrEqual(t, len(page), limit)
			said = append(said, keptLines(ctx, page)...)
			if cursor = next; next == "" {
				break
			}
		}
		assert.Equal(t, want, said, "pages of %d", limit)
		assert.Empty(t, cursor, "pages of %d", limit)
	}

	page, next, err := b.ListAddresses(ctx, other, "", 1)
	require.NoError(t, err)
	assert.Empty(t, next, "a page that ends with the last one that is kept, where nobody has an address")
	assert.Equal(t, []string{"help@beta.example kept"}, keptLines(ctx, page))
}

func TestServiceGiveAName(t *testing.T) {
	t.Parallel()
	b, _, ctx := newKeptBench(t)
	byAlice, acme, alice := b.acme(ctx, t)
	beta := b.company(ctx, t, "beta", "beta.example")
	builds, hers := b.machine(ctx, t, acme, "builds", "", 1), b.machine(ctx, t, acme, "hers", alice.ID, 1)
	theirs := b.machine(ctx, t, beta, "theirs", "", 1)
	b.joins(ctx, t, acme, ruleHuman{ID: theirs}, identity.RoleMember)

	got, err := b.giveName(byAlice, acme, builds, "Builds@acme.example")
	require.NoError(t, err)
	assert.Equal(t, "builds@acme.example", got.Value)
	assert.Equal(t, builds, got.UserID)
	assert.Equal(t, identity.ForName, got.Use)
	told, wrote := b.events.taken()
	assert.NotEmpty(t, told)
	assert.Len(t, wrote, 1)

	again, err := b.giveName(byAlice, acme, builds, "builds@acme.example")
	require.NoError(t, err)
	assert.Equal(t, got, again)
	b.quiet(t)

	_, err = b.KeepAddress(byAlice, acme, "help@acme.example", "")
	require.NoError(t, err)
	b.events.taken()
	free := b.machine(ctx, t, acme, "free", "", 1)
	before := b.rows(ctx, t)
	for name, test := range map[string]struct {
		identityID, typed string
		code              connect.Code
		reason            refusal.Reason
	}{
		"a second one":                      {builds, "deploys@acme.example", connect.CodeAlreadyExists, refusal.AddressHeld},
		"one that somebody has":             {builds, "alice@acme.example", connect.CodeAlreadyExists, refusal.AddressHeld},
		"to an identity of a person's":      {hers, "hers@acme.example", connect.CodeNotFound, refusal.AddressTargetUnknown},
		"to another company's with a place": {theirs, "theirs@acme.example", connect.CodeNotFound, refusal.AddressTargetUnknown},
		"to a person":                       {alice.ID, "alice.a@acme.example", connect.CodeNotFound, refusal.AddressTargetUnknown},
		"to nobody":                         {"nobody", "nobody@acme.example", connect.CodeNotFound, refusal.AddressTargetUnknown},
		"on another company's domain":       {builds, "builds@beta.example", connect.CodeFailedPrecondition, refusal.AddressNotOurs},
		"one the company keeps for nobody":  {free, "help@acme.example", connect.CodeFailedPrecondition, refusal.AddressKept},
	} {
		_, err := b.giveName(byAlice, acme, test.identityID, test.typed)
		t.Run(name, func(t *testing.T) { makingRefused(t, err, test.code, test.reason) })
		assert.Equal(t, before, b.rows(ctx, t), name)
		b.quiet(t)
	}
}

// keeps has a company keep addresses for nobody, and kept reads those that are kept on a domain, whoever keeps them.
func (b *domainsBench) keeps(ctx context.Context, t *testing.T, tenantID string, addresses ...string) {
	t.Helper()
	for _, address := range addresses {
		_, domain, _ := strings.Cut(address, "@")
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
			return store.NewKeptAddresses(b.db).Add(ctx, identity.KeptAddress{
				ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Value: address, Address: address, Domain: domain,
				CreatedAtMs: 1, UpdatedAtMs: 1,
			})
		}))
	}
}

func (b *domainsBench) kept(ctx context.Context, t *testing.T, domain string) []string {
	t.Helper()
	rows, err := b.db.Query(ctx, `SELECT address FROM kept_addresses WHERE project_id = $1 AND domain = $2 ORDER BY address`,
		identity.ProjectOf(ctx).ID, domain)
	require.NoError(t, err)
	addresses, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	return addresses
}

func TestWhatIsKeptFollowsTheDomains(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)

	t.Run("a domain that becomes another name, its turn as the main one, and its end", func(t *testing.T) {
		acme, main, old := b.pair(ctx, t, "acme")
		b.keeps(ctx, t, acme, "help@acme.example", "help@acme-old.example", "sales@acme-old.example")

		_, err := b.SetAlias(ctx, old.ID, main.ID, false)
		require.NoError(t, err)
		assert.Equal(t, []string{"help@acme.example", "sales@acme.example"}, b.kept(ctx, t, main.Domain))
		assert.Empty(t, b.kept(ctx, t, old.Domain))

		_, err = b.SetAlias(ctx, old.ID, main.ID, true)
		require.NoError(t, err)
		assert.Empty(t, b.kept(ctx, t, main.Domain))
		assert.Equal(t, []string{"help@acme-old.example", "sales@acme-old.example"}, b.kept(ctx, t, old.Domain))

		_, err = b.SetAlias(ctx, main.ID, "", false)
		require.NoError(t, err)
		assert.Equal(t, []string{"help@acme.example", "sales@acme.example"}, b.kept(ctx, t, main.Domain), "it goes on keeping them")
		assert.Equal(t, []string{"help@acme-old.example", "sales@acme-old.example"}, b.kept(ctx, t, old.Domain))
	})

	t.Run("not while somebody has one of them on the other domain", func(t *testing.T) {
		for name, has := range map[string]struct {
			keeps, address string
			change         []func(*identity.Identifier)
		}{
			"on the main one":                      {"help@%s-old.example", "help@%s.example", nil},
			"on the other one":                     {"help@%s.example", "help@%s-old.example", nil},
			"only as a provider names it, on main": {"help@%s-old.example", "help@%s.example", []func(*identity.Identifier){domainsRemembered}},
			"only as a provider names it, on old":  {"help@%s.example", "help@%s-old.example", []func(*identity.Identifier){domainsRemembered}},
		} {
			t.Run(name, func(t *testing.T) {
				company := "clash" + identity.NewID()[:8]
				tenantID, main, old := b.pair(ctx, t, company)
				b.keeps(ctx, t, tenantID, strings.ReplaceAll(has.keeps, "%s", company))
				b.address(ctx, t, b.account(ctx, t, company), strings.ReplaceAll(has.address, "%s", company), has.change...)

				_, err := b.SetAlias(ctx, old.ID, main.ID, false)
				refused := domainsRefused(t, err, connect.CodeFailedPrecondition, refusal.DomainAliasNamesHeld)
				details, ok := refused.Detail.(*identitypb.DomainAliasRefusedDetails)
				require.True(t, ok)
				assert.Equal(t, []string{"help@" + main.Domain}, details.GetAddresses())
				assert.Equal(t, old, b.row(ctx, t, old.ID))
			})
		}
	})

	t.Run("a domain that is given up, and one that stood for it", func(t *testing.T) {
		acme, main, old := b.pair(ctx, t, "gone")
		_, err := b.SetAlias(ctx, old.ID, main.ID, false)
		require.NoError(t, err)
		b.keeps(ctx, t, acme, "help@gone.example")
		_, err = b.RemoveDomain(ctx, acme, main.ID)
		require.NoError(t, err)
		assert.Empty(t, b.kept(ctx, t, main.Domain))
		assert.Equal(t, []string{"help@gone-old.example"}, b.kept(ctx, t, old.Domain))
	})

	t.Run("a domain that another company proves", func(t *testing.T) {
		acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
		b.has(ctx, t, acme, "taken.example", domainVerified)
		b.keeps(ctx, t, acme, "help@taken.example")
		robot, bob := b.account(ctx, t, "robot"), b.account(ctx, t, "bob")
		b.address(ctx, t, robot, "builds@taken.example", func(row *identity.Identifier) {
			row.Use, row.ProvedAtMs, row.OfferedByTenantID = identity.ForName, 0, acme
		})
		b.address(ctx, t, bob, "bob@taken.example")
		ours := b.has(ctx, t, beta, "taken.example", domainPending)
		b.publishes(ours)
		_, err := b.CheckDomain(ctx, ours.ID)
		require.NoError(t, err)
		assert.Empty(t, b.kept(ctx, t, "taken.example"), "the next company decides what it keeps")
		assert.Empty(t, b.names(ctx, t, robot), "nobody proved a name, so it stays with nobody")
		assert.Equal(t, []string{"bob@taken.example"}, b.names(ctx, t, bob))
	})
}
