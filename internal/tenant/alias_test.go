package tenant

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// pair makes a company with two verified domains that have nothing to do with each other yet.
func (b *domainsBench) pair(ctx context.Context, t *testing.T, name string) (tenantID string, main, old identity.Domain) {
	t.Helper()
	tenantID = b.company(ctx, t, name)
	return tenantID, b.has(ctx, t, tenantID, name+".example", domainVerified), b.has(ctx, t, tenantID, name+"-old.example", domainVerified)
}

// domainsStanding is a domain once it stands for another, or for none where main is nil.
func domainsStanding(row identity.Domain, main *identity.Domain) identity.Domain {
	row.AliasOfDomainID, row.UpdatedAtMs = "", domainsNow
	if main != nil {
		row.AliasOfDomainID = main.ID
	}
	return row
}

func TestServiceSetAlias(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	acme, main, old := b.pair(ctx, t, "acme")
	alice, bob := identity.CallerOf(ctx).UserID, b.account(ctx, t, "bob")
	b.address(ctx, t, alice, "alice@acme.example")
	typed := b.address(ctx, t, alice, "alice@acme-old.example")
	b.address(ctx, t, bob, "bob@acme-old.example")
	b.place(ctx, t, acme, typed, identity.RoleOwner, identity.PlaceActive)
	b.connections.signsIn(main)
	b.connections.signsIn(old)

	t.Run("a name one account holds on both is joined", func(t *testing.T) {
		set, err := b.SetAlias(ctx, old.ID, main.ID, false)
		require.NoError(t, err)
		assert.Equal(t, Aliased{Domain: domainsStanding(old, &main), Joined: 1}, set)
		assert.Equal(t, set.Domain, b.row(ctx, t, old.ID))
		assert.Equal(t, main, b.row(ctx, t, main.ID))
		assert.Equal(t, []string{"alice@acme.example typed alice@acme-old.example"}, b.names(ctx, t, alice), "the one the place hangs on")
		assert.Equal(t, []string{"bob@acme.example typed bob@acme-old.example"}, b.names(ctx, t, bob))
		assert.Equal(t, "owner active "+typed.ID, b.placeOf(ctx, t, acme, alice))
		assert.Equal(t, []string{main.ID}, b.connections.signIns(), "the sign-in of the main domain speaks for both")
		assert.Equal(t, []identity.Dropped{{ProjectID: old.ProjectID, Domain: old.Domain}}, b.attached.taken())
		assert.Equal(t, []string{
			domainsWrote(old, `{"action":"alias","domain":"acme-old.example","alias_of":"acme.example","joined":1}`),
		}, b.events.taken())
	})
	t.Run("asked again", func(t *testing.T) {
		set, err := b.SetAlias(ctx, old.ID, main.ID, false)
		require.NoError(t, err)
		assert.Equal(t, Aliased{Domain: domainsStanding(old, &main)}, set)
		assert.Empty(t, b.events.taken())
		assert.Empty(t, b.attached.taken())
	})
	t.Run("a proof that was under way finds the account by the name it has now", func(t *testing.T) {
		control, err := b.d.Domains.Control(ctx, old.Domain)
		require.NoError(t, err)
		require.NotNil(t, control)
		var holder string
		require.NoError(t, b.db.QueryRow(ctx,
			`SELECT user_id FROM identifiers WHERE project_id = $1 AND value = $2 AND state <> 'taken_back'`,
			old.ProjectID, "bob@"+control.Domain.Domain).Scan(&holder))
		assert.Equal(t, bob, holder)
	})
	t.Run("ended", func(t *testing.T) {
		set, err := b.SetAlias(ctx, old.ID, "", false)
		require.NoError(t, err)
		assert.Equal(t, Aliased{Domain: domainsStanding(old, nil)}, set)
		assert.Equal(t, []string{"alice@acme-old.example"}, b.names(ctx, t, alice), "what was typed is the name again")
		assert.Equal(t, []string{"bob@acme-old.example"}, b.names(ctx, t, bob))
		assert.Equal(t, "owner active "+typed.ID, b.placeOf(ctx, t, acme, alice))
		assert.Equal(t, []string{
			domainsWrote(old, `{"action":"alias_ended","domain":"acme-old.example","alias_of":"acme.example"}`),
		}, b.events.taken())
		assert.Empty(t, b.attached.taken())
	})
	t.Run("ended again", func(t *testing.T) {
		set, err := b.SetAlias(ctx, old.ID, "", false)
		require.NoError(t, err)
		assert.Equal(t, Aliased{Domain: domainsStanding(old, nil)}, set)
		assert.Empty(t, b.events.taken())
	})
	t.Run("staff, whom the company hears of", func(t *testing.T) {
		_, err := b.SetAlias(domainsStaff(ctx), old.ID, main.ID, false)
		require.NoError(t, err)
		assert.Equal(t, []string{
			domainsWrote(old, `{"action":"alias","domain":"acme-old.example","alias_of":"acme.example","reason":"they called us"}`),
			domainsStaffDid(old),
		}, b.events.taken())
	})
}

func TestServiceSetAliasSwap(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	acme, main, old := b.pair(ctx, t, "acme")
	older := b.has(ctx, t, acme, "acme-older.example", domainVerified)
	bob, carol, dave := b.account(ctx, t, "bob"), b.account(ctx, t, "carol"), b.account(ctx, t, "dave")
	b.place(ctx, t, acme, b.address(ctx, t, bob, "bob@acme.example"), identity.RoleMember, identity.PlaceActive)
	b.place(ctx, t, acme, b.address(ctx, t, carol, "carol@acme-old.example"), identity.RoleAdmin, identity.PlaceActive)
	b.place(ctx, t, acme, b.address(ctx, t, dave, "dave@acme-older.example"), identity.RoleGuest, identity.PlaceActive)
	places := func() []string {
		return []string{b.placeOf(ctx, t, acme, bob), b.placeOf(ctx, t, acme, carol), b.placeOf(ctx, t, acme, dave)}
	}
	held := places()
	for _, alias := range []identity.Domain{old, older} {
		_, err := b.SetAlias(ctx, alias.ID, main.ID, false)
		require.NoError(t, err)
	}
	b.events.taken()
	b.attached.taken()

	t.Run("not while a sign-in is for the main domain alone", func(t *testing.T) {
		b.connections.signsIn(main)
		_, err := b.SetAlias(ctx, old.ID, main.ID, true)
		domainsRefused(t, err, connect.CodeFailedPrecondition, refusal.DomainAliasInvalid)
		assert.Equal(t, domainsStanding(old, &main), b.row(ctx, t, old.ID))
		b.connections.all = nil
	})
	t.Run("not where the sign-ins cannot be read", func(t *testing.T) {
		b.connections.failed = errDomainsFault
		defer func() { b.connections.failed = nil }()
		_, err := b.SetAlias(ctx, old.ID, main.ID, true)
		require.ErrorIs(t, err, errDomainsFault)
		assert.Equal(t, main, b.row(ctx, t, main.ID))
	})
	t.Run("the alias is the main one, and all others stand for it", func(t *testing.T) {
		set, err := b.SetAlias(ctx, old.ID, main.ID, true)
		require.NoError(t, err)
		assert.Equal(t, Aliased{Domain: domainsStanding(old, nil)}, set)
		assert.Equal(t, domainsStanding(main, &old), b.row(ctx, t, main.ID))
		assert.Equal(t, domainsStanding(older, &old), b.row(ctx, t, older.ID))
		assert.Equal(t, []string{"bob@acme-old.example typed bob@acme.example"}, b.names(ctx, t, bob))
		assert.Equal(t, []string{"carol@acme-old.example"}, b.names(ctx, t, carol))
		assert.Equal(t, []string{"dave@acme-old.example typed dave@acme-older.example"}, b.names(ctx, t, dave))
		assert.Equal(t, held, places())
		assert.Equal(t, []string{
			domainsWrote(old, `{"action":"swapped","domain":"acme-old.example","alias_of":"acme.example"}`),
		}, b.events.taken())
	})
	t.Run("asked again", func(t *testing.T) {
		set, err := b.SetAlias(ctx, old.ID, main.ID, true)
		require.NoError(t, err)
		assert.Equal(t, Aliased{Domain: domainsStanding(old, nil)}, set)
		assert.Empty(t, b.events.taken())
	})
	t.Run("and back", func(t *testing.T) {
		_, err := b.SetAlias(ctx, main.ID, old.ID, true)
		require.NoError(t, err)
		assert.Equal(t, []string{"bob@acme.example"}, b.names(ctx, t, bob))
		assert.Equal(t, []string{"carol@acme.example typed carol@acme-old.example"}, b.names(ctx, t, carol))
		assert.Equal(t, held, places())
	})
}

func TestServiceSetAliasRefused(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)

	t.Run("two people hold one name", func(t *testing.T) {
		_, main, old := b.pair(ctx, t, "two")
		third := b.has(ctx, t, main.TenantID, "two-third.example", domainVerified, domainsAliasOf(main))
		alice, bob, carol := identity.CallerOf(ctx).UserID, b.account(ctx, t, "bob"), b.account(ctx, t, "carol")
		b.address(ctx, t, alice, "sales@two.example")
		b.address(ctx, t, bob, "sales@two-old.example")
		b.address(ctx, t, alice, "help@"+third.Domain, domainsKept("help@two.example"))
		b.address(ctx, t, bob, "help@two-old.example")
		b.address(ctx, t, carol, "carol@two-old.example")

		_, err := b.SetAlias(ctx, old.ID, main.ID, false)
		refused := domainsRefused(t, err, connect.CodeFailedPrecondition, refusal.DomainAliasNamesHeld)
		details, ok := refused.Detail.(*identitypb.DomainAliasRefusedDetails)
		require.True(t, ok)
		assert.ElementsMatch(t, []string{"sales@two-old.example", "help@two-old.example"}, details.GetAddresses())
		assert.NotContains(t, refused.Say, "@")
		assert.Equal(t, old, b.row(ctx, t, old.ID))
		assert.Equal(t, []string{"help@two-old.example", "sales@two-old.example"}, b.names(ctx, t, bob))
		assert.Equal(t, []string{"carol@two-old.example"}, b.names(ctx, t, carol))
		assert.Empty(t, b.events.taken())
	})
	t.Run("nothing is kept where one step fails", func(t *testing.T) {
		_, main, old := b.pair(ctx, t, "fault")
		dave := b.account(ctx, t, "dave")
		b.address(ctx, t, dave, "dave@fault-old.example")
		b.events.err = errDomainsFault
		defer func() { b.events.err = nil }()
		_, err := b.SetAlias(ctx, old.ID, main.ID, false)
		require.ErrorIs(t, err, errDomainsFault)
		assert.Equal(t, old, b.row(ctx, t, old.ID))
		assert.Equal(t, []string{"dave@fault-old.example"}, b.names(ctx, t, dave))
		assert.Empty(t, b.attached.taken())
	})
	t.Run("the accounts cannot be held", func(t *testing.T) {
		_, main, old := b.pair(ctx, t, "held")
		b.people.err = errDomainsFault
		defer func() { b.people.err = nil }()
		_, err := b.SetAlias(ctx, old.ID, main.ID, false)
		require.ErrorIs(t, err, errDomainsFault)
	})
	t.Run("no such domains", func(t *testing.T) {
		_, main, old := b.pair(ctx, t, "none")
		_, theirs, _ := b.pair(ctx, t, "theirs")
		for name, ids := range map[string][2]string{
			"the alias":          {"nothing", main.ID},
			"the main one":       {old.ID, "nothing"},
			"another company's":  {old.ID, theirs.ID},
			"neither, and ended": {"nothing", ""},
		} {
			t.Run(name, func(t *testing.T) {
				_, err := b.SetAlias(ctx, ids[0], ids[1], false)
				domainsRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown)
			})
		}
		_, err := b.SetAlias(storetest.Project(t, b.db), old.ID, main.ID, false)
		domainsRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown)
	})
	t.Run("only digests are kept in this project", func(t *testing.T) {
		_, main, old := b.pair(ctx, t, "digest")
		digests := domainsWays(ctx, func(ways *identity.ProjectWays) { ways.AddressesKept = digestsKept })
		_, err := b.SetAlias(digests, old.ID, main.ID, false)
		domainsRefused(t, err, connect.CodeFailedPrecondition, refusal.DomainAliasInvalid)
		assert.Equal(t, old, b.row(ctx, t, old.ID))
	})
}

func TestServiceSetAliasMeanwhile(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t, domainsConns)
	acme, main, old := b.pair(ctx, t, "acme")
	carol := b.account(ctx, t, "carol")

	err := b.meanwhile(ctx, t, func(inside context.Context) error {
		if _, err := b.d.Tenants.Lock(inside, acme); err != nil {
			return err
		}
		b.address(inside, t, carol, "carol@acme-old.example")
		return nil
	}, func(ctx context.Context) error {
		_, err := b.SetAlias(ctx, old.ID, main.ID, false)
		return err
	})
	require.NoError(t, err, "it begins again, with whoever has a name on it now")
	assert.Equal(t, []string{"carol@acme.example typed carol@acme-old.example"}, b.names(ctx, t, carol), "the address that came is not lost")
}

func TestServiceSetAliasAtOnce(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t, domainsConns)
	for i := range 10 {
		_, one, two := b.pair(ctx, t, "round-"+strconv.Itoa(i))
		set := func(domain, main identity.Domain) func() error {
			return func() error {
				_, err := b.SetAlias(ctx, domain.ID, main.ID, false)
				return err
			}
		}
		errs := domainsAtOnce(set(one, two), set(two, one))
		if errs[0] == nil {
			errs[0], one, two = errs[1], two, one
		} else {
			require.NoError(t, errs[1])
		}
		domainsRefused(t, errs[0], connect.CodeFailedPrecondition, refusal.DomainAliasInvalid)
		assert.Empty(t, b.row(ctx, t, one.ID).AliasOfDomainID, "never do two domains stand for each other")
		assert.Equal(t, one.ID, b.row(ctx, t, two.ID).AliasOfDomainID)
	}
}

func TestStandsAsAsked(t *testing.T) {
	t.Parallel()
	main, alone := identity.Domain{ID: "main"}, identity.Domain{ID: "domain"}
	alias := identity.Domain{ID: "domain", AliasOfDomainID: "main"}
	mainOfAlone := identity.Domain{ID: "main", AliasOfDomainID: "domain"}
	for name, test := range map[string]struct {
		domain identity.Domain
		main   *identity.Domain
		swap   bool
		want   bool
	}{
		"an alias of it already":             {alias, &main, false, true},
		"no alias yet":                       {alone, &main, false, false},
		"an alias of another":                {identity.Domain{ID: "domain", AliasOfDomainID: "third"}, &main, false, false},
		"ended already":                      {alone, nil, false, true},
		"to be ended":                        {alias, nil, false, false},
		"swapped already":                    {alone, &mainOfAlone, true, true},
		"to be swapped":                      {alias, &main, true, false},
		"a swap that does not say with what": {alone, nil, true, false},
	} {
		t.Run(name, func(t *testing.T) { assert.Equal(t, test.want, standsAsAsked(test.domain, test.main, test.swap)) })
	}
}

func TestCheckAlias(t *testing.T) {
	t.Parallel()
	domain := func(id string, change ...func(*identity.Domain)) *identity.Domain {
		row := &identity.Domain{ID: id, TenantID: "acme", Status: domainVerified}
		for _, c := range change {
			c(row)
		}
		return row
	}
	of := func(id string) func(*identity.Domain) {
		return func(row *identity.Domain) { row.AliasOfDomainID = id }
	}
	theirs := func(row *identity.Domain) { row.TenantID = "beta" }
	pending := func(row *identity.Domain) { row.Status = domainPending }
	given := func(row *identity.Domain) { row.VerificationMethod = byProduct }
	others := []identity.Domain{*domain("other", of("domain"))}

	for name, test := range map[string]struct {
		domain, main *identity.Domain
		aliases      []identity.Domain
		swap         bool
		code         connect.Code
		reason       refusal.Reason
	}{
		"two of one company":            {domain: domain("domain"), main: domain("main")},
		"an alias that gets another":    {domain: domain("domain", of("third")), main: domain("main")},
		"ended":                         {domain: domain("domain", of("main"))},
		"swapped":                       {domain: domain("domain", of("main")), main: domain("main"), swap: true},
		"itself":                        {domain: domain("domain"), main: domain("domain"), code: connect.CodeFailedPrecondition, reason: refusal.DomainAliasInvalid},
		"none":                          {main: domain("main"), code: connect.CodeNotFound, reason: refusal.DomainUnknown},
		"another company's":             {domain: domain("domain", theirs), main: domain("main"), code: connect.CodeNotFound, reason: refusal.DomainUnknown},
		"for another company's":         {domain: domain("domain"), main: domain("main", theirs), code: connect.CodeNotFound, reason: refusal.DomainUnknown},
		"pending":                       {domain: domain("domain", pending), main: domain("main"), code: connect.CodeFailedPrecondition, reason: refusal.DomainNotVerified},
		"for a pending one":             {domain: domain("domain"), main: domain("main", pending), code: connect.CodeFailedPrecondition, reason: refusal.DomainNotVerified},
		"one the product gave":          {domain: domain("domain", given), main: domain("main"), code: connect.CodePermissionDenied, reason: refusal.DomainOfTheProduct},
		"for one the product gave":      {domain: domain("domain"), main: domain("main", given), code: connect.CodePermissionDenied, reason: refusal.DomainOfTheProduct},
		"an alias of an alias":          {domain: domain("domain"), main: domain("main", of("third")), code: connect.CodeFailedPrecondition, reason: refusal.DomainAliasInvalid},
		"one with aliases":              {domain: domain("domain"), main: domain("main"), aliases: others, code: connect.CodeFailedPrecondition, reason: refusal.DomainAliasInvalid},
		"one with aliases, with swap":   {domain: domain("domain"), main: domain("main"), aliases: others, swap: true, code: connect.CodeFailedPrecondition, reason: refusal.DomainAliasInvalid},
		"two that stand apart, swapped": {domain: domain("domain"), main: domain("main"), swap: true, code: connect.CodeFailedPrecondition, reason: refusal.DomainAliasInvalid},
		"an alias of another, swapped":  {domain: domain("domain", of("third")), main: domain("main"), swap: true, code: connect.CodeFailedPrecondition, reason: refusal.DomainAliasInvalid},
		"a swap that names only one":    {domain: domain("domain", of("main")), swap: true, code: connect.CodeInvalidArgument, reason: refusal.TenantRequestInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			err := checkAlias(test.domain, test.main, test.aliases, "acme", test.swap)
			if test.code == 0 {
				require.NoError(t, err)
				return
			}
			domainsRefused(t, err, test.code, test.reason)
		})
	}
}

func TestRenames(t *testing.T) {
	t.Parallel()
	name := func(id, userID, value string, change ...func(*identity.Identifier)) identity.Identifier {
		row := identity.Identifier{ID: id, UserID: userID, Kind: identity.KindEmail, Value: value, Address: value, State: identity.IdentifierActive}
		for _, c := range change {
			c(&row)
		}
		return row
	}
	typed := func(address string) func(*identity.Identifier) {
		return func(row *identity.Identifier) { row.Address = address }
	}
	offered := func(row *identity.Identifier) { row.State = identity.IdentifierOffered }
	username := func(row *identity.Identifier) { row.Kind = identity.KindUsername }
	under := func(name identity.Identifier) string { return valueAt(name, "acme.example") }

	for test, c := range map[string]struct {
		alias, main []identity.Identifier
		plan        []Renaming
		held        []string
	}{
		"nobody on the main one": {
			alias: []identity.Identifier{name("1", "alice", "alice@old.example")},
			plan:  []Renaming{{IdentifierID: "1", UserID: "alice", Value: "alice@acme.example"}},
		},
		"the same account on both": {
			alias: []identity.Identifier{name("1", "alice", "alice@old.example")},
			main:  []identity.Identifier{name("2", "alice", "alice@acme.example")},
			plan:  []Renaming{{IdentifierID: "1", UserID: "alice", Value: "alice@acme.example"}},
		},
		"two accounts": {
			alias: []identity.Identifier{name("1", "alice", "alice@old.example"), name("3", "bob", "bob@old.example")},
			main:  []identity.Identifier{name("2", "carol", "alice@acme.example")},
			plan:  []Renaming{{IdentifierID: "3", UserID: "bob", Value: "bob@acme.example"}},
			held:  []string{"alice@old.example"},
		},
		"offered to another": {
			alias: []identity.Identifier{name("1", "alice", "alice@old.example")},
			main:  []identity.Identifier{name("2", "carol", "alice@acme.example", offered)},
			held:  []string{"alice@old.example"},
		},
		"what comes after a plus is the same name": {
			alias: []identity.Identifier{name("1", "alice", "alice@old.example", typed("alice+news@old.example"))},
			main:  []identity.Identifier{name("2", "carol", "alice@acme.example")},
			held:  []string{"alice+news@old.example"},
		},
		"another kind of name is no such name": {
			alias: []identity.Identifier{name("1", "alice", "alice@old.example", username)},
			main:  []identity.Identifier{name("2", "carol", "alice@acme.example")},
			plan:  []Renaming{{IdentifierID: "1", UserID: "alice", Value: "alice@acme.example"}},
		},
		"none on the alias": {main: []identity.Identifier{name("2", "carol", "alice@acme.example")}},
	} {
		t.Run(test, func(t *testing.T) {
			plan, held := renames(c.alias, c.main, under)
			assert.Equal(t, c.plan, plan)
			assert.Equal(t, c.held, held)
		})
	}
}

func TestValueAt(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "alice@acme.example",
		valueAt(identity.Identifier{Value: "alice@old.example", Address: "alice+news@old.example"}, "acme.example"))
}

func TestHoldersOf(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"alice", "bob"}, holdersOf([]identity.Identifier{{UserID: "bob"}, {UserID: "alice"}, {UserID: "bob"}}))
	assert.Empty(t, holdersOf(nil))
}

func TestAllLocked(t *testing.T) {
	t.Parallel()
	names := []identity.Identifier{{UserID: "alice"}, {UserID: "bob"}}
	require.NoError(t, allLocked(names, []string{"alice", "bob", "carol"}))
	require.NoError(t, allLocked(nil, nil))
	domainsRefused(t, allLocked(names, []string{"alice"}), connect.CodeAborted, refusal.TenantChangedMeanwhile)
}

func TestReadable(t *testing.T) {
	t.Parallel()
	require.NoError(t, readable([]identity.Identifier{{Value: "alice@acme.example"}}))
	require.NoError(t, readable(nil))
	err := readable([]identity.Identifier{{Value: "alice@acme.example"}, {Value: strings.Repeat("0", 64)}})
	refused := domainsRefused(t, err, connect.CodeFailedPrecondition, refusal.DomainAliasInvalid)
	assert.NotContains(t, refused.Say, "000", "nor is the digest said")
}

func TestServiceEndAliases(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	end := func(ctx context.Context, d identity.Domain) error {
		return b.db.InTx(ctx, func(ctx context.Context) error { return b.endAliases(ctx, d) })
	}

	t.Run("two aliases, which stay verified domains of the company", func(t *testing.T) {
		acme, main, old := b.pair(ctx, t, "acme")
		prior := b.has(ctx, t, acme, "acme-prior.example", domainVerified, domainsAliasOf(main))
		_, err := b.d.Domains.SetAlias(ctx, old.ID, main.ID, 1)
		require.NoError(t, err)
		bob, carol := b.account(ctx, t, "bob"), b.account(ctx, t, "carol")
		b.address(ctx, t, bob, "bob@acme-old.example", domainsKept("bob@acme.example"))
		b.address(ctx, t, carol, "carol+news@acme-prior.example", domainsKept("carol@acme.example"))
		b.address(ctx, t, carol, "c@acme.example")

		require.NoError(t, end(domainsStaff(ctx), main))
		assert.Equal(t, domainsStanding(old, nil), b.row(ctx, t, old.ID))
		assert.Equal(t, domainsStanding(prior, nil), b.row(ctx, t, prior.ID))
		assert.Equal(t, main, b.row(ctx, t, main.ID))
		assert.Equal(t, []string{"bob@acme-old.example"}, b.names(ctx, t, bob))
		assert.Equal(t, []string{"c@acme.example", "carol@acme-prior.example typed carol+news@acme-prior.example"}, b.names(ctx, t, carol))
		assert.Equal(t, []string{
			domainsWrote(old, `{"action":"alias_ended","domain":"acme-old.example","alias_of":"acme.example"}`),
			domainsWrote(prior, `{"action":"alias_ended","domain":"acme-prior.example","alias_of":"acme.example"}`),
		}, b.events.taken(), "who did it, and why, stands with the domain that goes")
	})
	t.Run("none", func(t *testing.T) {
		_, main, old := b.pair(ctx, t, "none")
		require.NoError(t, end(ctx, main))
		assert.Equal(t, main, b.row(ctx, t, main.ID))
		assert.Equal(t, old, b.row(ctx, t, old.ID))
		assert.Empty(t, b.events.taken())
	})
	t.Run("a domain that stands for another itself", func(t *testing.T) {
		acme, main, _ := b.pair(ctx, t, "itself")
		alias := b.has(ctx, t, acme, "itself-older.example", domainVerified, domainsAliasOf(main))
		require.NoError(t, end(ctx, alias))
		assert.Equal(t, domainsStanding(alias, nil), b.row(ctx, t, alias.ID))
		b.events.taken()
	})
	t.Run("a name of which only a digest is kept", func(t *testing.T) {
		acme, main, _ := b.pair(ctx, t, "digest")
		alias := b.has(ctx, t, acme, "digest-prior.example", domainVerified, domainsAliasOf(main))
		b.address(ctx, t, b.account(ctx, t, "dave"), "dave@digest-prior.example", domainsKept(strings.Repeat("0", 64)),
			func(row *identity.Identifier) { row.Address = "" })
		domainsRefused(t, end(ctx, main), connect.CodeFailedPrecondition, refusal.DomainAliasInvalid)
		assert.Equal(t, alias, b.row(ctx, t, alias.ID))
	})
}
