package tenant

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// domainsRemembered makes an identifier one of a provider, which only remembers the address it was given.
func domainsRemembered(row *identity.Identifier) {
	row.Kind, row.Source, row.Value = identity.KindProvider, "google", "subject-of-"+row.UserID
}

func TestServiceRemoveDomain(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	alice := identity.CallerOf(ctx).UserID

	t.Run("while people belong by it", func(t *testing.T) {
		acme := b.company(ctx, t, "Acme")
		row := b.has(ctx, t, acme, "in-use.example", domainVerified)
		b.connections.signsIn(row)
		bob, bobs := b.person(ctx, t, "bob", "bob@in-use.example")
		_, carols := b.person(ctx, t, "carol", "carol@in-use.example")
		b.place(ctx, t, acme, bobs, identity.RoleMember, identity.PlacePaused)
		b.place(ctx, t, acme, carols, identity.RoleGuest, identity.PlaceActive)

		_, err := b.RemoveDomain(ctx, acme, row.ID)
		refused := domainsRefused(t, err, connect.CodeFailedPrecondition, refusal.DomainInUse)
		details, ok := refused.Detail.(*identitypb.DomainInUseDetails)
		require.True(t, ok)
		assert.Equal(t, int32(1), details.GetMembers())
		assert.Equal(t, int32(1), details.GetGuests())
		assert.Equal(t, row, b.row(ctx, t, row.ID))
		assert.Equal(t, []string{row.ID}, b.connections.signIns())
		assert.Equal(t, []string{"bob@in-use.example"}, b.names(ctx, t, bob))
		assert.Empty(t, b.events.taken())
		b.connections.all = nil
	})
	t.Run("everything the company had by it goes, and only that", func(t *testing.T) {
		acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
		main := b.has(ctx, t, acme, "acme.example", domainVerified)
		alias := b.has(ctx, t, acme, "acme-old.example", domainVerified, domainsAliasOf(main))
		b.connections.signsIn(main)

		// dave left: the address is as it was, and there is another. erin never proved the one here. frank came from before the
		// domain was verified. Of gina only a provider remembers an address, and it remembers dave's too.
		dave, _ := b.person(ctx, t, "dave", "dave@acme.example")
		b.address(ctx, t, dave, "dave@example.com")
		b.address(ctx, t, dave, "dave@acme.example", domainsRemembered)
		erin, _ := b.person(ctx, t, "erin", "erin@example.com")
		b.address(ctx, t, erin, "erin@acme.example", func(row *identity.Identifier) {
			row.State, row.OfferedByTenantID = identity.IdentifierOffered, acme
		})
		frank, before := b.person(ctx, t, "frank", "frank@acme.example")
		b.place(ctx, t, beta, before, identity.RoleMember, identity.PlaceActive)
		gina, _ := b.person(ctx, t, "gina", "gina@example.com")
		b.address(ctx, t, gina, "gina@acme.example", domainsRemembered)
		// hugo belongs by the alias, and keeps the address and the place.
		hugo := b.account(ctx, t, "hugo")
		by := b.address(ctx, t, hugo, "hugo@acme-old.example", domainsKept("hugo@acme.example"))
		b.place(ctx, t, acme, by, identity.RoleMember, identity.PlaceActive)

		taken, err := b.RemoveDomain(ctx, acme, main.ID)
		require.NoError(t, err)
		assert.Equal(t, 4, taken)
		assert.Equal(t, []string{
			"dave@acme.example domain " + alice, "erin@acme.example domain " + alice,
			"frank@acme.example domain " + alice, "gina@acme.example domain " + alice,
		}, b.leaving.asked)
		gone, err := b.d.Domains.ByID(ctx, main.ID)
		require.NoError(t, err)
		assert.Nil(t, gone)
		assert.Equal(t, domainsStanding(alias, nil), b.row(ctx, t, alias.ID))
		assert.Empty(t, b.connections.signIns())
		for userID, want := range map[string][]string{
			dave: {"dave@example.com"}, erin: {"erin@example.com"}, frank: {}, gina: {"gina@example.com"}, hugo: {"hugo@acme-old.example"},
		} {
			assert.Equal(t, want, b.names(ctx, t, userID))
		}
		accounts, err := b.people.Some(ctx, frank)
		require.NoError(t, err)
		assert.Len(t, accounts, 1, "whoever had an address from before keeps the account")
		assert.Equal(t, "member active "+by.ID, b.placeOf(ctx, t, acme, hugo))
		assert.Equal(t, []string{
			domainsWrote(alias, `{"action":"alias_ended","domain":"acme-old.example","alias_of":"acme.example"}`),
			domainsTold("domain.removed", main),
			domainsWrote(main, `{"action":"removed","domain":"acme.example","addresses_taken_back":4}`),
		}, b.events.taken())

		again, err := b.RemoveDomain(ctx, acme, main.ID)
		require.NoError(t, err)
		assert.Equal(t, 4, again, "sent again, it answers as before")
		assert.Empty(t, b.events.taken())
		assert.Len(t, b.leaving.asked, 4)
		_, err = b.RemoveDomain(ctx, beta, main.ID)
		domainsRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown)

		next := b.has(ctx, t, beta, "acme.example", domainPending)
		on, err := b.d.Addresses.Outside(ctx, beta, next.Domain)
		require.NoError(t, err)
		assert.Empty(t, on, "whoever verifies the name next finds nobody on it")
	})
	t.Run("one that nobody verified", func(t *testing.T) {
		acme := b.company(ctx, t, "Acme")
		row := b.has(ctx, t, acme, "pending.example", domainPending)
		ivan, _ := b.person(ctx, t, "ivan", "ivan@pending.example")
		b.leaving.asked = nil
		taken, err := b.RemoveDomain(domainsStaff(ctx), acme, row.ID)
		require.NoError(t, err)
		assert.Zero(t, taken)
		assert.Empty(t, b.leaving.asked)
		assert.Equal(t, []string{"ivan@pending.example"}, b.names(ctx, t, ivan))
		assert.Equal(t, []string{
			domainsWrote(row, `{"action":"removed","domain":"pending.example","addresses_taken_back":0,"reason":"they called us"}`),
			domainsStaffDid(row),
		}, b.events.taken(), "nobody hears of the end of what never was")
		again, err := b.RemoveDomain(ctx, acme, row.ID)
		require.NoError(t, err)
		assert.Zero(t, again)
	})
	t.Run("an alias", func(t *testing.T) {
		acme := b.company(ctx, t, "Acme")
		main := b.has(ctx, t, acme, "main.example", domainVerified)
		alias := b.has(ctx, t, acme, "alias.example", domainVerified, domainsAliasOf(main))
		judy, kept := b.person(ctx, t, "judy", "judy@main.example")
		b.place(ctx, t, acme, kept, identity.RoleMember, identity.PlaceActive)
		karl := b.account(ctx, t, "karl")
		b.address(ctx, t, karl, "karl@alias.example", domainsKept("karl@main.example"))
		b.leaving.asked = nil

		taken, err := b.RemoveDomain(ctx, acme, alias.ID)
		require.NoError(t, err)
		assert.Equal(t, 1, taken)
		assert.Equal(t, []string{"karl@alias.example domain " + alice}, b.leaving.asked)
		assert.Empty(t, b.names(ctx, t, karl))
		assert.Equal(t, []string{"judy@main.example"}, b.names(ctx, t, judy))
		assert.Equal(t, main, b.row(ctx, t, main.ID))
		b.events.taken()
	})
	t.Run("another company's", func(t *testing.T) {
		acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
		theirs := b.has(ctx, t, beta, "beta.example", domainVerified)
		_, err := b.RemoveDomain(ctx, acme, theirs.ID)
		domainsRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown)
		assert.Equal(t, theirs, b.row(ctx, t, theirs.ID))
	})
	t.Run("nothing is kept where one step fails", func(t *testing.T) {
		acme := b.company(ctx, t, "Acme")
		row := b.has(ctx, t, acme, "fault.example", domainVerified)
		b.connections.signsIn(row)
		lena, _ := b.person(ctx, t, "lena", "lena@fault.example")
		b.events.err = errDomainsFault
		defer func() { b.events.err = nil }()
		_, err := b.RemoveDomain(ctx, acme, row.ID)
		require.ErrorIs(t, err, errDomainsFault)
		assert.Equal(t, row, b.row(ctx, t, row.ID))
		assert.Equal(t, []string{"lena@fault.example"}, b.names(ctx, t, lena))
		assert.Equal(t, []string{row.ID}, b.connections.signIns())
		b.connections.all = nil
	})
	t.Run("an address cannot be taken back", func(t *testing.T) {
		acme := b.company(ctx, t, "Acme")
		row := b.has(ctx, t, acme, "stays.example", domainVerified)
		b.person(ctx, t, "mona", "mona@stays.example")
		b.leaving.failed = errDomainsFault
		defer func() { b.leaving.failed = nil }()
		_, err := b.RemoveDomain(ctx, acme, row.ID)
		require.ErrorIs(t, err, errDomainsFault)
		assert.NotContains(t, err.Error(), "mona")
		assert.Equal(t, row, b.row(ctx, t, row.ID))
	})
	t.Run("only a digest of an address on it is kept", func(t *testing.T) {
		acme := b.company(ctx, t, "Acme")
		row := b.has(ctx, t, acme, "digest.example", domainVerified)
		digest := strings.Repeat("0", 64)
		nils := b.account(ctx, t, "nils")
		b.address(ctx, t, nils, "nils@digest.example", domainsKept(digest), func(row *identity.Identifier) { row.Address = "" })
		b.leaving.asked = nil

		taken, err := b.RemoveDomain(ctx, acme, row.ID)
		require.NoError(t, err)
		assert.Equal(t, 1, taken)
		assert.Equal(t, []string{digest + " domain " + alice}, b.leaving.asked)
		assert.Empty(t, b.names(ctx, t, nils))
		gone, err := b.d.Domains.ByID(ctx, row.ID)
		require.NoError(t, err)
		assert.Nil(t, gone)
	})
	t.Run("the open invitations to addresses on it", func(t *testing.T) {
		acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
		row := b.has(ctx, t, acme, "invited.example", domainVerified)
		open := func(id, tenantID, address, status string) {
			t.Helper()
			require.NoError(t, b.d.Invitations.Insert(ctx, identity.TenantInvitation{
				ID: id, ProjectID: row.ProjectID, TenantID: tenantID, TokenHash: "hash-of-" + id, Email: address,
				Role: identity.RoleMember, Status: status, ExpiresAtMs: domainsNow + 1000, CreatedAtMs: domainsNow,
			}))
		}
		open("there", acme, "olga@invited.example", "pending")
		open("taken-up", acme, "paul@invited.example", "accepted")
		open("elsewhere", acme, "olga@example.com", "pending")
		open("theirs", beta, "olga@invited.example", "pending")

		_, err := b.RemoveDomain(ctx, acme, row.ID)
		require.NoError(t, err)
		status := map[string]string{}
		for _, tenantID := range []string{acme, beta} {
			invitations, err := b.d.Invitations.List(ctx, row.ProjectID, tenantID)
			require.NoError(t, err)
			for _, i := range invitations {
				status[i.ID] = i.Status
			}
		}
		assert.Equal(t, map[string]string{
			"there": "revoked", "taken-up": "accepted", "elsewhere": "pending", "theirs": "pending",
		}, status, "whoever has the domain next gives these addresses to others")
	})
}

func TestServiceRemoveDomainMeanwhile(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t, domainsConns)
	acme := b.company(ctx, t, "Acme")

	t.Run("somebody joins by it", func(t *testing.T) {
		row := b.has(ctx, t, acme, "acme.example", domainVerified)
		bob, by := b.person(ctx, t, "bob", "bob@acme.example")
		err := b.meanwhile(ctx, t, func(inside context.Context) error {
			if _, err := b.d.Tenants.Lock(inside, acme); err != nil {
				return err
			}
			b.place(inside, t, acme, by, identity.RoleMember, identity.PlaceActive)
			return nil
		}, func(ctx context.Context) error {
			_, err := b.RemoveDomain(ctx, acme, row.ID)
			return err
		})
		domainsRefused(t, err, connect.CodeFailedPrecondition, refusal.DomainInUse)
		assert.Equal(t, "member active "+by.ID, b.placeOf(ctx, t, acme, bob))
		assert.Equal(t, row, b.row(ctx, t, row.ID))
	})
	t.Run("somebody gets an address on it", func(t *testing.T) {
		row := b.has(ctx, t, acme, "given.example", domainVerified)
		carol := b.account(ctx, t, "carol")
		remove := func(ctx context.Context) error {
			_, err := b.RemoveDomain(ctx, acme, row.ID)
			return err
		}
		err := b.meanwhile(ctx, t, func(inside context.Context) error {
			if _, err := b.d.Tenants.Lock(inside, acme); err != nil {
				return err
			}
			b.address(inside, t, carol, "carol@given.example")
			return nil
		}, remove)
		require.NoError(t, err, "it begins again, with whoever got one")
		assert.Empty(t, b.names(ctx, t, carol))
	})
	t.Run("somebody it is about gets a place in another company", func(t *testing.T) {
		row := b.has(ctx, t, acme, "joined.example", domainVerified)
		beta := b.company(ctx, t, "Beta")
		erin, by := b.person(ctx, t, "erin", "erin@joined.example")
		remove := func(ctx context.Context) error {
			_, err := b.RemoveDomain(ctx, acme, row.ID)
			return err
		}
		err := b.meanwhile(ctx, t, func(inside context.Context) error {
			if _, err := b.d.Tenants.Lock(inside, acme, beta); err != nil {
				return err
			}
			b.place(inside, t, beta, by, identity.RoleMember, identity.PlaceActive)
			return nil
		}, remove)
		require.NoError(t, err, "it begins again, and locks the other company in its order")
		assert.Empty(t, b.names(ctx, t, erin))
	})
	t.Run("the same call twice", func(t *testing.T) {
		row := b.has(ctx, t, acme, "twice.example", domainVerified)
		b.person(ctx, t, "dave", "dave@twice.example")
		b.events.taken()
		var taken [2]int
		errs := domainsAtOnce(
			func() (err error) { taken[0], err = b.RemoveDomain(ctx, acme, row.ID); return err },
			func() (err error) { taken[1], err = b.RemoveDomain(ctx, acme, row.ID); return err },
		)
		assert.Equal(t, []error{nil, nil}, errs)
		assert.Equal(t, [2]int{1, 1}, taken)
		assert.Len(t, b.events.taken(), 2, "one event and one line")
	})
}

// What takes an address back locks its holder, and every company they have a place in. All of them are locked before it
// is asked, or it would lock an account while its company is held.
func TestServiceRemoveDomainLocksFirst(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t, domainsConns)
	acme, beta, gamma := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta"), b.company(ctx, t, "Gamma")
	main := b.has(ctx, t, acme, "acme.example", domainVerified)
	b.has(ctx, t, acme, "acme-old.example", domainVerified, domainsAliasOf(main))
	waits := b.has(ctx, t, acme, "soon.example", domainPending)

	// bob was removed from Beta, and dana belongs there by another address. Of carol only a provider names an address on the
	// domain. erin gets back what they typed on its alias. Nothing of frank's is on it.
	_, bobs := b.person(ctx, t, "bob", "bob@acme.example")
	b.place(ctx, t, beta, bobs, identity.RoleMember, identity.PlaceInactive)
	carol, _ := b.person(ctx, t, "carol", "carol@example.com")
	b.address(ctx, t, carol, "carol@acme.example", domainsRemembered)
	dana, danas := b.person(ctx, t, "dana", "dana@example.com")
	b.address(ctx, t, dana, "dana@acme.example")
	b.place(ctx, t, beta, danas, identity.RoleMember, identity.PlaceActive)
	erin := b.account(ctx, t, "erin")
	b.address(ctx, t, erin, "erin@acme-old.example", domainsKept("erin@acme.example"))
	_, franks := b.person(ctx, t, "frank", "frank@soon.example")
	b.place(ctx, t, gamma, franks, identity.RoleMember, identity.PlaceActive)

	accounts, companies, err := b.behind(ctx, main)
	require.NoError(t, err)
	assert.Equal(t, []string{bobs.UserID, carol, dana, erin}, accounts)
	assert.Equal(t, slices.Sorted(slices.Values([]string{acme, beta})), companies)
	accounts, companies, err = b.behind(ctx, waits)
	require.NoError(t, err)
	assert.Empty(t, accounts, "whoever is on a domain that is not verified loses nothing")
	assert.Equal(t, []string{acme}, companies)

	free := func(sql string) (names []string) {
		rows, err := b.db.Query(ctx, sql+` WHERE project_id = $1 ORDER BY name FOR UPDATE SKIP LOCKED`, identity.ProjectOf(ctx).ID)
		if assert.NoError(t, err) {
			names, err = pgx.CollectRows(rows, pgx.RowTo[string])
			assert.NoError(t, err)
		}
		return names
	}
	asked := 0
	b.leaving.before = func() {
		asked++
		assert.Equal(t, []string{"alice", "frank"}, free(`SELECT name FROM users`))
		assert.Equal(t, []string{"Gamma"}, free(`SELECT name FROM tenants`))
	}
	_, err = b.RemoveDomain(ctx, acme, main.ID)
	require.NoError(t, err)
	assert.Positive(t, asked)
}

func TestServiceRemovedBefore(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
	line := func(t *testing.T, domainID, details string) {
		t.Helper()
		require.NoError(t, b.events.Audit(ctx, identity.AuditEvent{
			EventType: whatDomain, TenantID: acme, Target: domainID, Success: true, Details: json.RawMessage(details),
		}))
	}
	line(t, "removed", `{"action":"added","domain":"acme.example"}`)
	line(t, "removed", `{"action":"removed","domain":"acme.example","addresses_taken_back":7}`)
	line(t, "none", `{"action":"removed","domain":"none.example","addresses_taken_back":0}`)
	line(t, "taken", `{"action":"taken_over","domain":"taken.example"}`)
	line(t, "silent", `{"action":"removed","domain":"silent.example"}`)
	line(t, "broken", `[]`)

	for name, test := range map[string]struct {
		tenantID, domainID string
		want               int
	}{
		"removed":              {acme, "removed", 7},
		"removed with nothing": {acme, "none", 0},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := b.removedBefore(ctx, test.tenantID, test.domainID)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
	for name, test := range map[string]struct{ tenantID, domainID string }{
		"never there":                        {acme, "nothing"},
		"another company's":                  {beta, "removed"},
		"gone in another way than this call": {acme, "taken"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := b.removedBefore(ctx, test.tenantID, test.domainID)
			domainsRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown)
		})
	}
	for name, domainID := range map[string]string{"a line without its number": "silent", "a line nobody can read": "broken"} {
		t.Run(name, func(t *testing.T) {
			_, err := b.removedBefore(ctx, acme, domainID)
			require.Error(t, err)
			var refused *identity.Refusal
			assert.NotErrorAs(t, err, &refused, "a fault is no answer")
		})
	}
	t.Run("the list no longer goes back that far", func(t *testing.T) {
		_, err := b.db.Exec(ctx, `DELETE FROM audit_events WHERE project_id = $1 AND target = 'removed'`, identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		_, err = b.removedBefore(ctx, acme, "removed")
		domainsRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown)
	})
}

func TestAddressName(t *testing.T) {
	t.Parallel()
	digest := strings.Repeat("0", 64)
	for name, test := range map[string]struct {
		row  identity.Identifier
		want identity.Name
	}{
		"an address": {
			identity.Identifier{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice+news@acme.example", Domain: "acme.example"},
			identity.Name{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice+news@acme.example", Domain: "acme.example"},
		},
		"an address of which a digest is kept": {
			identity.Identifier{Kind: identity.KindEmail, Value: digest, Domain: "acme.example", ValueKeyVersion: 2},
			identity.Name{Kind: identity.KindEmail, Value: digest, Domain: "acme.example", KeyVersion: 2},
		},
		"one a provider remembers": {
			identity.Identifier{Kind: identity.KindProvider, Source: "google", Value: "subject", Address: "alice+news@acme.example", Domain: "acme.example"},
			identity.Name{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice+news@acme.example", Domain: "acme.example"},
		},
		"one a provider remembers, of which a digest is kept": {
			identity.Identifier{Kind: identity.KindProvider, Source: "google", Value: "subject", Address: digest, Domain: "acme.example"},
			identity.Name{Kind: identity.KindEmail, Value: digest, Domain: "acme.example"},
		},
	} {
		t.Run(name, func(t *testing.T) { assert.Equal(t, test.want, addressName(test.row)) })
	}
}
