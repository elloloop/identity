package tenant

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// addressesBench is the bench of a company's rule with the accounts' and the members' own parts, which keep the names
// and the places. open are the sessions that have their person's own space open.
type addressesBench struct {
	*ruleBench
	accounts *account.Service
	logins   *addressesLogins
	open     map[string]bool
}

func newAddressesBench(t *testing.T, change ...func(*pgxpool.Config)) (*addressesBench, context.Context) {
	t.Helper()
	rule, ctx := newRuleBench(t, change...)
	b := &addressesBench{
		ruleBench: rule, logins: &addressesLogins{rows: store.NewAttachedLogins(rule.db)}, open: map[string]bool{},
	}
	moves := &addressesMoves{faults: b.faults}
	b.accounts = account.New(account.Deps{
		DB: b.db, Users: store.NewUsers(b.db), Identifiers: b.names, Marks: store.NewCredentialsUnderTenant(b.db),
		Resets: store.NewPasswordResetTokens(b.db), Places: b.d.Places, Companies: b.d.Tenants, Domains: b.d.Domains,
		Events: b.events, Teller: b.teller, Members: moves, Rules: b.Service, Ending: addressesEnding{},
		AppPasswords: addressesPasses{}, Proofs: addressesProofs{}, Digests: addressesDigests{}, PublicMail: domainsMail{"example.com"},
		Policies: func(context.Context) (account.Policy, error) { return account.Policy{}, nil },
		Now:      b.clock.Load, Log: b.d.Log,
	})
	moves.Members = member.New(member.Deps{
		DB: b.db, Memberships: b.d.Places, Companies: b.d.Tenants, Rules: b.Service, People: b.accounts, Events: b.events,
		Now: b.clock.Load, Log: b.d.Log,
	})
	b.d.People, b.d.Members, b.d.Attached = addressesPeople{b.accounts, b.faults}, moves, b.logins
	b.d.Sessions = addressesOwn{open: b.open, faults: b.faults}
	b.d.Accounts = addressesAccounts{b.accounts, b.faults}
	return b, ctx
}

// addressesAccounts says who holds an address through the accounts' own part.
type addressesAccounts struct {
	identity.Accounts
	faults *ruleFaults
}

func (a addressesAccounts) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	if err := a.faults.of("holder"); err != nil {
		return nil, err
	}
	return a.Accounts.Holder(ctx, n)
}

// addressesPeople gives addresses through the accounts' own part, as the server does.
type addressesPeople struct {
	*account.Service
	faults *ruleFaults
}

func (p addressesPeople) Offer(ctx context.Context, userID string, address identity.Name, o Offering) (*identity.Identifier, bool, error) {
	if err := p.faults.of("offer"); err != nil {
		return nil, false, err
	}
	return p.Service.Offer(ctx, userID, address, o.TenantID, o.AtOnce, o.MovesPlace)
}

func (addressesPeople) Rename(context.Context, []Renaming) (int, error) {
	return 0, errors.New("no address gets another value here")
}

// addressesMoves moves places through the members' own part.
type addressesMoves struct {
	identity.Members
	faults *ruleFaults
}

func (m *addressesMoves) Move(ctx context.Context, tenantID, userID, identifierID string) error {
	if err := m.faults.of("move"); err != nil {
		return err
	}
	return m.Members.Move(ctx, tenantID, userID, identifierID)
}

// addressesLogins reads what is attached to accounts, and keeps whose somebody asked for.
type addressesLogins struct {
	Attached
	rows  *store.AttachedLogins
	asked []string
}

func (l *addressesLogins) Of(ctx context.Context, userIDs ...string) ([]identity.AttachedLogin, error) {
	l.asked = append(l.asked, userIDs...)
	return l.rows.OfAccounts(ctx, identity.ProjectOf(ctx).ID, userIDs, 0)
}

// addressesOwn answers whether a session has its person's own space open.
type addressesOwn struct {
	identity.Sessions
	open   map[string]bool
	faults *ruleFaults
}

func (o addressesOwn) Own(_ context.Context, sid string, _ bool) (identity.Missing, error) {
	if err := o.faults.of("own"); err != nil {
		return nil, err
	}
	if o.open[sid] {
		return nil, nil
	}
	return identity.Missing{{{Way: identity.WayEmailCode}}}, nil
}

// addressesEnding and addressesPasses are the sessions and app passwords of people who have none by the address that
// goes.
type addressesEnding struct{ account.Ending }

func (addressesEnding) Unproved(context.Context, string, []string, identity.End) (int, error) {
	return 0, nil
}

func (addressesEnding) Joined(context.Context, string, string, string) error { return nil }

type addressesPasses struct{ identity.AppPasswords }

func (addressesPasses) End(context.Context, string) (int, error) { return 0, nil }

// addressesProofs are the open proofs of addresses nobody is proving.
type addressesProofs struct{ account.Proofs }

func (addressesProofs) Void(context.Context, ...identity.Name) (int, error) { return 0, nil }

// addressesDigests are the settings of a project that keeps addresses as they are.
type addressesDigests struct{}

var errAddressesDigest = errors.New("this project keeps no digest of an address")

func (addressesDigests) Digests(context.Context, string) ([]string, int32, error) {
	return nil, 0, errAddressesDigest
}

func (addressesDigests) EndingKey(context.Context) (int32, error) { return 0, errAddressesDigest }

func (addressesDigests) Hold(ctx context.Context) (context.Context, error) { return ctx, nil }

// made makes an account one that a company made.
func (b *addressesBench) made(ctx context.Context, t *testing.T, tenantID string, who ruleHuman) {
	t.Helper()
	b.does(ctx, t, `UPDATE users SET managed_by_tenant_id = $3 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, who.ID, tenantID)
}

// asks has the holder of an account that a company made ask it to let the account go by an address of their own.
func (b *addressesBench) asks(ctx context.Context, t *testing.T, tenantID string, by identity.Identifier, atMs int64) {
	t.Helper()
	b.does(ctx, t, `
		INSERT INTO credentials_under_tenant (project_id, user_id, kind, credential_id, tenant_id, added_at_ms, release_asked_at_ms)
		VALUES ($1, $2, 'identifier', $3, $4, 1, $5)`, by.ProjectID, by.UserID, by.ID, tenantID, atMs)
}

// kept returns the addresses of an account, each with its state and what taking it does.
func (b *addressesBench) kept(ctx context.Context, t *testing.T, who ruleHuman) []string {
	t.Helper()
	return b.reads(ctx, t, `
		SELECT address || ' ' || state || CASE WHEN offered_by_tenant_id <> '' THEN ' by the company' ELSE '' END ||
			CASE WHEN offer_moves_place THEN ' with the place' ELSE '' END
		FROM identifiers WHERE project_id = $1 AND user_id = $2 AND state <> 'taken_back' ORDER BY address`, who.ID)
}

// hangsOn returns the address somebody's place in a company hangs on.
func (b *addressesBench) hangsOn(ctx context.Context, t *testing.T, tenantID string, who ruleHuman) string {
	t.Helper()
	by := b.reads(ctx, t, `
		SELECT i.address FROM tenant_memberships AS m
		JOIN identifiers AS i ON i.project_id = m.project_id AND i.id = m.identifier_id
		WHERE m.project_id = $1 AND m.tenant_id = $2 AND m.user_id = $3`, tenantID, who.ID)
	require.Len(t, by, 1)
	return by[0]
}

// rows returns every row that giving an address could change.
func (b *addressesBench) rows(ctx context.Context, t *testing.T) []string {
	t.Helper()
	names := b.reads(ctx, t, `SELECT r::text AS found FROM identifiers AS r WHERE r.project_id = $1 ORDER BY found`)
	return append(b.everything(ctx, t), names...)
}

// addressesTyped makes an address one that nobody proved, and addressesProvedAt one that was proved at a time.
func addressesTyped(row *identity.Identifier) {
	row.State, row.ProvedAtMs, row.LastUsedAtMs = identity.IdentifierUnproved, 0, 0
}

func addressesProvedAt(atMs int64) func(*identity.Identifier) {
	return func(row *identity.Identifier) { row.AddedAtMs, row.ProvedAtMs, row.LastUsedAtMs = atMs, atMs, atMs }
}

// addressesOffered makes an address one that a company offers.
func addressesOffered(tenantID string) func(*identity.Identifier) {
	return func(row *identity.Identifier) {
		row.State, row.OfferedByTenantID = identity.IdentifierOffered, tenantID
		row.ProvedAtMs, row.LastUsedAtMs = 0, 0
	}
}

// addressesSays is what a line of the list says: the address, whose it is, and what is true of it.
func addressesSays(ctx context.Context, a Address) string {
	said := []string{a.Address, strings.TrimPrefix(a.UserID, identity.ProjectOf(ctx).ID+"-")}
	for _, each := range []struct {
		is   bool
		word string
	}{
		{a.State == identity.IdentifierOffered, "offered"},
		{a.State == identity.IdentifierUnproved, "unproved"},
		{a.MadeByTenant, "made"},
		{a.Member, "member"},
		{a.FromBefore, "before"},
	} {
		if each.is {
			said = append(said, each.word)
		}
	}
	return strings.Join(said, " ")
}

func addressesSaid(ctx context.Context, rows []Address) []string {
	said := make([]string, len(rows))
	for i, row := range rows {
		said[i] = addressesSays(ctx, row)
	}
	return said
}

func TestServiceListAddresses(t *testing.T) {
	t.Parallel()
	b, ctx := newAddressesBench(t)
	_, acme, _ := b.acme(ctx, t)
	b.belongs(ctx, t, acme, "bob", identity.RoleMember)
	greta := b.human(ctx, t, "greta", "greta@example.com")
	b.address(ctx, t, greta, "greta@acme.example", addressesProvedAt(ruleNow-40*ruleDay))
	hana := b.human(ctx, t, "hana", "hana@example.com")
	b.joins(ctx, t, acme, hana, identity.RoleMember)
	b.address(ctx, t, hana, "hana@acme.example", addressesOffered(acme))
	fay := b.belongs(ctx, t, acme, "fay", identity.RoleMember)
	b.made(ctx, t, acme, fay)
	b.attaches(ctx, t, acme, fay, identity.KindPhone, "+15550142")
	b.asks(ctx, t, acme, b.address(ctx, t, fay, "fay@example.com"), ruleNow-2000)
	b.asks(ctx, t, acme, b.address(ctx, t, fay, "fay.f@example.com"), ruleNow-1000)

	beta, gamma := b.company(ctx, t, "beta", "beta.example"), b.company(ctx, t, "gamma")
	erin := b.human(ctx, t, "erin", "erin@beta.example")
	b.joins(ctx, t, beta, erin, identity.RoleOwner)
	b.joins(ctx, t, gamma, erin, identity.RoleOwner)

	want := []string{
		"alice@acme.example alice member", "bob@acme.example bob member", "fay@acme.example fay made member",
		"greta@acme.example greta before", "hana@acme.example hana offered",
	}
	rows, next, err := b.ListAddresses(ctx, acme, "", 0)
	require.NoError(t, err)
	assert.Empty(t, next)
	require.Equal(t, want, addressesSaid(ctx, rows))

	t.Run("who asks to be let go, and what is attached", func(t *testing.T) {
		for i, row := range rows {
			if i == 2 {
				continue
			}
			assert.Empty(t, row.Asks, row.Address)
			assert.Empty(t, row.Attached, row.Address)
		}
		asks := rows[2].Asks
		require.Len(t, asks, 2)
		assert.Equal(t, []string{"fay@example.com", "fay.f@example.com"}, []string{asks[0].Address, asks[1].Address})
		assert.Equal(t, ruleNow-2000, asks[0].AskedAtMs)
		require.Len(t, rows[2].Attached, 1)
		assert.Equal(t, "+15550142", rows[2].Attached[0].Value)
		assert.Equal(t, []string{fay.ID}, b.logins.asked, "what people have on accounts of their own is not even read")
	})

	t.Run("a page and the next", func(t *testing.T) {
		var said []string
		var sizes []int
		cursor := ""
		for {
			page, next, err := b.ListAddresses(ctx, acme, cursor, 2)
			require.NoError(t, err)
			said, sizes = append(said, addressesSaid(ctx, page)...), append(sizes, len(page))
			if next == "" {
				break
			}
			cursor = next
		}
		assert.Equal(t, want, said)
		assert.Equal(t, []int{2, 2, 1}, sizes)
	})

	t.Run("a page that ends with the list", func(t *testing.T) {
		page, next, err := b.ListAddresses(ctx, acme, "", len(want))
		require.NoError(t, err)
		assert.Len(t, page, len(want))
		assert.Empty(t, next)
	})

	t.Run("a company without a domain", func(t *testing.T) {
		page, next, err := b.ListAddresses(ctx, gamma, "", 0)
		require.NoError(t, err)
		assert.Equal(t, []Address{}, page)
		assert.Empty(t, next)
	})

	t.Run("another company sees its own alone", func(t *testing.T) {
		page, _, err := b.ListAddresses(ctx, beta, "", 0)
		require.NoError(t, err)
		assert.Equal(t, []string{"erin@beta.example erin member"}, addressesSaid(ctx, page))
	})

	t.Run("a cursor that is none", func(t *testing.T) {
		_, _, err := b.ListAddresses(ctx, acme, "%", 2)
		makingRefused(t, err, connect.CodeInvalidArgument, refusal.TenantCursorInvalid)
	})

	t.Run("the database is gone", func(t *testing.T) {
		gone, cancel := context.WithCancel(ctx)
		cancel()
		_, _, err := b.ListAddresses(gone, acme, "", 2)
		require.ErrorIs(t, err, context.Canceled)
	})
}

func TestAddressOf(t *testing.T) {
	t.Parallel()
	const verified = ruleNow - 30*ruleDay
	domains := []identity.Domain{{ID: "main", TenantID: "acme", Domain: "acme.example", Status: domainVerified, VerifiedAtMs: verified}}
	for name, test := range map[string]struct {
		change     func(row *store.TenantAddressRow)
		member     bool
		fromBefore bool
	}{
		"somebody's own account, proved since": {change: func(*store.TenantAddressRow) {}},
		"a member by it": {
			change: func(row *store.TenantAddressRow) {
				row.PlaceStatus, row.PlaceIdentifierID = identity.PlaceActive, row.ID
			},
			member: true,
		},
		"a member by it, who had it before": {
			change: func(row *store.TenantAddressRow) {
				row.PlaceStatus, row.PlaceIdentifierID = identity.PlaceActive, row.ID
				row.ProvedAtMs = verified - 1
			},
			member: true,
		},
		"a member by another": {change: func(row *store.TenantAddressRow) {
			row.PlaceStatus, row.PlaceIdentifierID = identity.PlaceActive, "another"
		}},
		"a member by another, who had it before": {
			change: func(row *store.TenantAddressRow) {
				row.PlaceStatus, row.PlaceIdentifierID = identity.PlaceActive, "another"
				row.ProvedAtMs = verified - 1
			},
			fromBefore: true,
		},
		"suspended": {
			change: func(row *store.TenantAddressRow) {
				row.PlaceStatus, row.PlaceIdentifierID = identity.PlaceSuspended, row.ID
			},
			member: true,
		},
		"asked to come in and waits": {change: func(row *store.TenantAddressRow) {
			row.PlaceStatus, row.PlaceIdentifierID = identity.PlacePending, row.ID
		}},
		"from before": {
			change:     func(row *store.TenantAddressRow) { row.ProvedAtMs = verified - 1 },
			fromBefore: true,
		},
		"proved again since": {change: func(row *store.TenantAddressRow) {
			row.AddedAtMs, row.ProvedAtMs = verified-ruleDay, verified
		}},
		"typed before and never proved": {
			change: func(row *store.TenantAddressRow) {
				row.State, row.AddedAtMs, row.ProvedAtMs = identity.IdentifierUnproved, verified-1, 0
			},
			fromBefore: true,
		},
		"typed since and never proved": {change: func(row *store.TenantAddressRow) {
			row.State, row.ProvedAtMs = identity.IdentifierUnproved, 0
		}},
		"offered": {change: func(row *store.TenantAddressRow) {
			row.State, row.OfferedByTenantID, row.ProvedAtMs = identity.IdentifierOffered, "acme", 0
		}},
		"offered before the domain was verified again": {change: func(row *store.TenantAddressRow) {
			row.State, row.OfferedByTenantID = identity.IdentifierOffered, "acme"
			row.AddedAtMs, row.ProvedAtMs = verified-1, 0
		}},
		"given and taken": {change: func(row *store.TenantAddressRow) {
			row.OfferedByTenantID, row.AddedAtMs, row.ProvedAtMs = "acme", verified-1, 0
		}},
		"given by whoever had the domain before": {
			change: func(row *store.TenantAddressRow) {
				row.OfferedByTenantID, row.AddedAtMs, row.ProvedAtMs = "beta", verified-1, 0
			},
			fromBefore: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			row := store.TenantAddressRow{
				Identifier: ruleAddress("work", "alice@acme.example", "acme.example"), AccountKind: identity.UserKindHuman,
				DomainID: "main", DomainVerifiedAtMs: verified,
			}
			row.UserID, row.AddedAtMs = "alice", ruleNow-ruleDay
			test.change(&row)
			got := addressOf(row, domains, nil, nil)
			assert.Equal(t, Address{TenantAddressRow: row, Member: test.member, FromBefore: test.fromBefore}, got)
		})
	}

	t.Run("only what is the holder's", func(t *testing.T) {
		t.Parallel()
		row := store.TenantAddressRow{Identifier: ruleAddress("work", "alice@acme.example", "acme.example"), DomainID: "main"}
		row.UserID = "alice"
		asks := []store.TenantReleaseAsk{
			{UserID: "alice", IdentifierID: "home", Address: "alice@example.com", AskedAtMs: 1},
			{UserID: "bob", IdentifierID: "bobs", Address: "bob@example.com", AskedAtMs: 2},
			{UserID: "alice", IdentifierID: "old", Address: "alice.a@example.com", AskedAtMs: 3},
		}
		attached := []identity.AttachedLogin{{ID: "p1", UserID: "bob"}, {ID: "p2", UserID: "alice"}}
		got := addressOf(row, domains, asks, attached)
		assert.Equal(t, []store.TenantReleaseAsk{asks[0], asks[2]}, got.Asks)
		assert.Equal(t, []identity.AttachedLogin{attached[1]}, got.Attached)
	})
}

func TestAlsoOn(t *testing.T) {
	t.Parallel()
	domains := []identity.Domain{
		{ID: "main", Domain: "Acme.example", Status: domainVerified},
		{ID: "old", Domain: "acme-old.example", Status: domainVerified, AliasOfDomainID: "main"},
		{ID: "in", Domain: "Acme.in.example", Status: domainVerified, AliasOfDomainID: "main"},
		{ID: "soon", Domain: "acme-soon.example", Status: domainPending, AliasOfDomainID: "main"},
		{ID: "shop", Domain: "shop.example", Status: domainVerified},
	}
	for name, test := range map[string]struct {
		address, domain string
		domains         []identity.Domain
		want            []string
	}{
		"typed on the main one": {
			"alice@acme.example", "acme.example", domains, []string{"alice@acme-old.example", "alice@acme.in.example"},
		},
		"typed on an alias": {
			"alice@acme-old.example", "acme-old.example", domains, []string{"alice@acme.example", "alice@acme.in.example"},
		},
		"as it was typed, before the @": {
			"a.lice+x@acme-old.example", "acme-old.example", domains[:2], []string{"a.lice+x@acme.example"},
		},
		"no alias":                    {"alice@shop.example", "shop.example", domains, nil},
		"a pending alias":             {"alice@acme.example", "acme.example", []identity.Domain{domains[0], domains[3]}, nil},
		"no address kept":             {"", "acme.example", domains, nil},
		"on no domain of the company": {"alice@beta.example", "beta.example", domains, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := alsoOn(identity.Identifier{Address: test.address, Domain: test.domain}, test.domains)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestServiceGiveAddress(t *testing.T) {
	t.Parallel()
	const atOnce, offered = `{"at_once":true}`, `{"at_once":false}`

	t.Run("offered to a member", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAddressesBench(t)
		byAlice, acme, alice := b.acme(ctx, t)
		bob := b.human(ctx, t, "bob", "bob@example.com")
		b.joins(ctx, t, acme, bob, identity.RoleMember)
		before := b.place(ctx, t, acme, bob)

		got, err := b.GiveAddress(byAlice, acme, bob.ID, " Bob@Acme.example ", false)
		require.NoError(t, err)
		assert.Equal(t, "bob@acme.example bob offered", addressesSays(ctx, got))
		assert.Equal(t, []string{"bob@acme.example offered by the company", "bob@example.com active"}, b.kept(ctx, t, bob))
		assert.Equal(t, before, b.place(ctx, t, acme, bob))
		told, wrote := b.events.taken()
		assert.Equal(t, []identity.Event{
			{Type: "address.offered", TenantID: acme, UserID: bob.ID, Address: "bob@acme.example"},
		}, told)
		assert.Equal(t, []ruleWrote{{"address_given", acme, alice.ID, bob.ID, offered}}, wrote)

		again, err := b.GiveAddress(byAlice, acme, bob.ID, "bob@acme.example", false)
		require.NoError(t, err)
		assert.Equal(t, got, again, "the same twice is answered the same")
		b.quiet(t)

		_, err = b.GiveAddress(byAlice, acme, bob.ID, "bob@acme.example", true)
		require.NoError(t, err)
		assert.Equal(t, []string{"bob@acme.example offered by the company with the place", "bob@example.com active"}, b.kept(ctx, t, bob))
		assert.Equal(t, before, b.place(ctx, t, acme, bob), "the place waits for them to take it")
		told, wrote = b.events.taken()
		assert.Len(t, told, 1)
		assert.Len(t, wrote, 1)
	})

	t.Run("to oneself", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAddressesBench(t)
		byAlice, acme, alice := b.acme(ctx, t)

		got, err := b.GiveAddress(byAlice, acme, alice.ID, "sales@acme.example", false)
		require.NoError(t, err)
		assert.Equal(t, "sales@acme.example alice offered", addressesSays(ctx, got), "their own space is closed")
		b.events.taken()

		byKey := identity.WithCaller(ctx, identity.Caller{UserID: alice.ID})
		got, err = b.GiveAddress(byKey, acme, alice.ID, "help@acme.example", false)
		require.NoError(t, err)
		assert.Equal(t, "help@acme.example alice offered", addressesSays(ctx, got), "there is no session whose space could be open")
		b.events.taken()

		b.open[alice.SID] = true
		got, err = b.GiveAddress(byAlice, acme, alice.ID, "sales@acme.example", false)
		require.NoError(t, err)
		assert.Equal(t, "sales@acme.example alice", addressesSays(ctx, got))
		assert.Contains(t, b.kept(ctx, t, alice), "sales@acme.example active by the company")
		assert.Equal(t, "alice@acme.example", b.hangsOn(ctx, t, acme, alice))
		told, wrote := b.events.taken()
		assert.Equal(t, []identity.Event{
			{Type: "address.given", TenantID: acme, UserID: alice.ID, Address: "sales@acme.example"},
		}, told)
		assert.Equal(t, []ruleWrote{{"address_given", acme, alice.ID, alice.ID, atOnce}}, wrote)

		bob := b.belongs(ctx, t, acme, "bob", identity.RoleMember)
		got, err = b.GiveAddress(byAlice, acme, bob.ID, "robert@acme.example", false)
		require.NoError(t, err)
		assert.Equal(t, "robert@acme.example bob offered", addressesSays(ctx, got), "it is the giver's space that is open")
	})

	t.Run("at once to an account the company made", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAddressesBench(t)
		byAlice, acme, alice := b.acme(ctx, t)
		fay := b.belongs(ctx, t, acme, "fay", identity.RoleMember)
		b.made(ctx, t, acme, fay)

		got, err := b.GiveAddress(byAlice, acme, fay.ID, "fay.f@acme.example", false)
		require.NoError(t, err)
		assert.Equal(t, "fay.f@acme.example fay made", addressesSays(ctx, got))
		assert.Equal(t, "fay@acme.example", b.hangsOn(ctx, t, acme, fay))
		b.events.taken()

		got, err = b.GiveAddress(byAlice, acme, fay.ID, "fay.g@acme.example", true)
		require.NoError(t, err)
		assert.Equal(t, "fay.g@acme.example fay made member", addressesSays(ctx, got))
		assert.Equal(t, "fay.g@acme.example", b.hangsOn(ctx, t, acme, fay))
		told, wrote := b.events.taken()
		assert.Equal(t, []identity.Event{
			{Type: "address.given", TenantID: acme, UserID: fay.ID, Address: "fay.g@acme.example"},
		}, told)
		require.Len(t, wrote, 2)
		assert.Equal(t, ruleWrote{"address_given", acme, alice.ID, fay.ID, atOnce}, wrote[0])
		assert.Equal(t, "member_changed", wrote[1].What)
	})

	t.Run("offered to an account another company made", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAddressesBench(t)
		byAlice, acme, _ := b.acme(ctx, t)
		beta := b.company(ctx, t, "beta", "beta.example")
		erin := b.human(ctx, t, "erin", "erin@beta.example")
		b.made(ctx, t, beta, erin)
		b.joins(ctx, t, acme, erin, identity.RoleGuest)

		got, err := b.GiveAddress(byAlice, acme, erin.ID, "erin@acme.example", false)
		require.NoError(t, err)
		assert.Equal(t, "erin@acme.example erin offered", addressesSays(ctx, got))
	})

	t.Run("on an alias", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAddressesBench(t)
		byAlice, acme, _ := b.acme(ctx, t)
		domains, err := b.d.Domains.Of(ctx, acme)
		require.NoError(t, err)
		b.verified(ctx, t, acme, "acme-old.example", domainsAliasOf(domains[0]))
		bob := b.human(ctx, t, "bob", "bob@example.com")
		b.joins(ctx, t, acme, bob, identity.RoleMember)

		got, err := b.GiveAddress(byAlice, acme, bob.ID, "bob@acme-old.example", false)
		require.NoError(t, err)
		assert.Equal(t, "bob@acme-old.example bob offered", addressesSays(ctx, got))
		assert.Equal(t, "bob@acme.example", got.Value, "it is looked up by the main name")
		assert.Equal(t, []string{"bob@acme.example"}, got.Also)
		told, _ := b.events.taken()
		require.Len(t, told, 1)
		assert.Equal(t, "bob@acme-old.example", told[0].Address)

		same, err := b.GiveAddress(byAlice, acme, bob.ID, "bob@acme.example", false)
		require.NoError(t, err)
		assert.Equal(t, got, same, "on the main one it is the same address")
		b.quiet(t)
	})

	t.Run("somebody else only typed it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAddressesBench(t)
		byAlice, acme, alice := b.acme(ctx, t)
		bob, greta := b.human(ctx, t, "bob", "bob@example.com"), b.human(ctx, t, "greta", "greta@example.com")
		b.joins(ctx, t, acme, bob, identity.RoleMember)
		b.address(ctx, t, greta, "bob@acme.example", addressesTyped)

		got, err := b.GiveAddress(byAlice, acme, bob.ID, "bob@acme.example", false)
		require.NoError(t, err)
		assert.Equal(t, "bob@acme.example bob offered", addressesSays(ctx, got))
		assert.Equal(t, []string{"greta@example.com active"}, b.kept(ctx, t, greta), "the company speaks for its own domain")
		_, wrote := b.events.taken()
		assert.Contains(t, wrote, ruleWrote{"address_given", acme, alice.ID, bob.ID, offered})
	})

	t.Run("by the product's staff", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAddressesBench(t)
		_, acme, _ := b.acme(ctx, t)
		bob := b.human(ctx, t, "bob", "bob@example.com")
		b.joins(ctx, t, acme, bob, identity.RoleMember)

		got, err := b.GiveAddress(ruleStaff(ctx), acme, bob.ID, "bob@acme.example", false)
		require.NoError(t, err)
		assert.Equal(t, "bob@acme.example bob offered", addressesSays(ctx, got))
		_, wrote := b.events.taken()
		assert.Equal(t, []ruleWrote{
			{"address_given", acme, "staff", bob.ID, offered},
			{"staff_change", acme, "staff", bob.ID, `{"what":"address_given","reason":"they called us"}`},
		}, wrote)
	})

	t.Run("two members at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAddressesBench(t, ruleConns)
		byAlice, acme, _ := b.acme(ctx, t)
		bob, carol := b.belongs(ctx, t, acme, "bob", identity.RoleMember), b.belongs(ctx, t, acme, "carol", identity.RoleMember)
		give := func(who ruleHuman) func() error {
			return func() error {
				_, err := b.GiveAddress(byAlice, acme, who.ID, "sales@acme.example", false)
				return err
			}
		}
		errs := ruleAtOnce(give(bob), give(carol))
		lost := slices.IndexFunc(errs, func(err error) bool { return err != nil })
		require.GreaterOrEqual(t, lost, 0, "both have it")
		require.NoError(t, errs[1-lost])
		makingRefused(t, errs[lost], connect.CodeAlreadyExists, refusal.AddressHeld)
		holders := b.reads(ctx, t, `SELECT user_id FROM identifiers WHERE project_id = $1 AND value = 'sales@acme.example'`)
		assert.Equal(t, []string{[]ruleHuman{bob, carol}[1-lost].ID}, holders)
		told, wrote := b.events.taken()
		assert.Len(t, told, 1)
		assert.Len(t, wrote, 1)
	})

	t.Run("whoever only typed it changes their account meanwhile", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAddressesBench(t, ruleConns)
		byAlice, acme, _ := b.acme(ctx, t)
		bob, greta := b.human(ctx, t, "bob", "bob@example.com"), b.human(ctx, t, "greta", "greta@example.com")
		b.joins(ctx, t, acme, bob, identity.RoleMember)
		b.joins(ctx, t, acme, greta, identity.RoleGuest)
		b.address(ctx, t, greta, "bob@acme.example", addressesTyped)
		// They hold their own account first and the company after it, as every change of an account does.
		err := b.meanwhile(ctx, t, func(ctx context.Context) error {
			_, err := b.accounts.Lock(ctx, greta.ID)
			return err
		}, func(ctx context.Context) error {
			_, err := b.GiveAddress(identity.WithCaller(ctx, identity.CallerOf(byAlice)), acme, bob.ID, "bob@acme.example", false)
			return err
		}, func(ctx context.Context) error {
			_, err := b.Hold(ctx, acme)
			return err
		})
		require.NoError(t, err)
		assert.Contains(t, b.kept(ctx, t, bob), "bob@acme.example offered by the company")
		assert.Equal(t, []string{"greta@example.com active"}, b.kept(ctx, t, greta))
	})

	t.Run("somebody types it meanwhile", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAddressesBench(t, ruleConns)
		byAlice, acme, _ := b.acme(ctx, t)
		bob, greta := b.human(ctx, t, "bob", "bob@example.com"), b.human(ctx, t, "greta", "greta@example.com")
		b.joins(ctx, t, acme, bob, identity.RoleMember)
		err := b.meanwhile(ctx, t, func(ctx context.Context) error {
			if _, err := b.Hold(ctx, acme); err != nil {
				return err
			}
			b.address(ctx, t, greta, "bob@acme.example", addressesTyped)
			return nil
		}, func(ctx context.Context) error {
			_, err := b.GiveAddress(identity.WithCaller(ctx, identity.CallerOf(byAlice)), acme, bob.ID, "bob@acme.example", false)
			return err
		})
		require.NoError(t, err, "it begins again, with whoever typed it")
		assert.Equal(t, []string{"greta@example.com active"}, b.kept(ctx, t, greta))
	})

	t.Run("the company gives the domain up meanwhile", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAddressesBench(t, ruleConns)
		byAlice, acme, _ := b.acme(ctx, t)
		bob := b.human(ctx, t, "bob", "bob@example.com")
		b.joins(ctx, t, acme, bob, identity.RoleMember)
		err := b.meanwhile(ctx, t, func(ctx context.Context) error {
			if _, err := b.Hold(ctx, acme); err != nil {
				return err
			}
			_, err := b.db.Exec(ctx, `UPDATE domains SET status = $3 WHERE project_id = $1 AND tenant_id = $2`,
				identity.ProjectOf(ctx).ID, acme, domainFailed)
			return err
		}, func(ctx context.Context) error {
			_, err := b.GiveAddress(identity.WithCaller(ctx, identity.CallerOf(byAlice)), acme, bob.ID, "bob@acme.example", false)
			return err
		})
		makingRefused(t, err, connect.CodeFailedPrecondition, refusal.AddressNotOurs)
		assert.Equal(t, []string{"bob@example.com active"}, b.kept(ctx, t, bob))
	})
}

func TestServiceGiveAddressRefused(t *testing.T) {
	t.Parallel()
	b, ctx := newAddressesBench(t)
	byAlice, acme, _ := b.acme(ctx, t)
	b.verified(ctx, t, acme, "soon.example", func(row *identity.Domain) { row.Status, row.VerifiedAtMs = domainPending, 0 })
	b.company(ctx, t, "beta", "beta.example")
	bob := b.human(ctx, t, "bob", "bob@example.com")
	b.joins(ctx, t, acme, bob, identity.RoleMember)
	b.address(ctx, t, bob, "bob.back@acme.example", func(row *identity.Identifier) { row.Use = identity.ForRecovery })
	b.belongs(ctx, t, acme, "carol", identity.RoleMember)
	greta := b.human(ctx, t, "greta", "greta@example.com")
	b.address(ctx, t, greta, "greta@acme.example", addressesProvedAt(ruleNow-40*ruleDay))
	dave, erin := b.belongs(ctx, t, acme, "dave", identity.RoleMember), b.belongs(ctx, t, acme, "erin", identity.RoleMember)
	b.changes(ctx, t, acme, dave, ruleStands(identity.PlaceSuspended))
	b.changes(ctx, t, acme, erin, ruleStands(identity.PlaceInactive))
	robot := b.belongs(ctx, t, acme, "robot", identity.RoleMember)
	b.makes(ctx, t, robot, rolesNonHuman)
	before := b.rows(ctx, t)

	for name, test := range map[string]struct {
		tenantID, userID, typed string
		code                    connect.Code
		reason                  refusal.Reason
	}{
		"on a domain that waits":        {acme, bob.ID, "bob@soon.example", connect.CodeFailedPrecondition, refusal.AddressNotOurs},
		"on another company's":          {acme, bob.ID, "bob@beta.example", connect.CodeFailedPrecondition, refusal.AddressNotOurs},
		"on nobody's":                   {acme, bob.ID, "bob@example.com", connect.CodeFailedPrecondition, refusal.AddressNotOurs},
		"below a domain of the company": {acme, bob.ID, "bob@mail.acme.example", connect.CodeFailedPrecondition, refusal.AddressNotOurs},
		"no address":                    {acme, bob.ID, "bob", connect.CodeInvalidArgument, refusal.IdentifierInvalid},
		"a colleague has it":            {acme, bob.ID, "carol@acme.example", connect.CodeAlreadyExists, refusal.AddressHeld},
		"a stranger has it from before": {
			acme, bob.ID, "greta@acme.example", connect.CodeAlreadyExists, refusal.AddressHeld,
		},
		"they keep it only to get their account back": {
			acme, bob.ID, "bob.back@acme.example", connect.CodeAlreadyExists, refusal.AddressHeld,
		},
		"somebody with no place": {acme, greta.ID, "greta.g@acme.example", connect.CodeNotFound, refusal.AddressTargetUnknown},
		"nobody":                 {acme, "nobody", "nobody@acme.example", connect.CodeNotFound, refusal.AddressTargetUnknown},
		"somebody suspended":     {acme, dave.ID, "dave.d@acme.example", connect.CodeNotFound, refusal.AddressTargetUnknown},
		"somebody who left":      {acme, erin.ID, "erin.e@acme.example", connect.CodeNotFound, refusal.AddressTargetUnknown},
		"a non-human identity":   {acme, robot.ID, "robot.r@acme.example", connect.CodeNotFound, refusal.AddressTargetUnknown},
		"in no company":          {"nowhere", bob.ID, "bob@acme.example", connect.CodeNotFound, refusal.TenantUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := b.GiveAddress(byAlice, test.tenantID, test.userID, test.typed, true)
			makingRefused(t, err, test.code, test.reason)
			assert.Equal(t, Address{}, got)
			assert.Equal(t, before, b.rows(ctx, t))
			b.quiet(t)
		})
	}
}

// addressesElsewhere gives an address that is none of the company's.
type addressesElsewhere struct{ People }

func (addressesElsewhere) Offer(context.Context, string, identity.Name, Offering) (*identity.Identifier, bool, error) {
	return &identity.Identifier{ID: "elsewhere", Use: identity.ForSignIn}, false, nil
}

func TestServiceGiveAddressIsAllOrNothing(t *testing.T) {
	t.Parallel()
	b, ctx := newAddressesBench(t)
	byAlice, acme, alice := b.acme(ctx, t)
	b.open[alice.SID] = true
	before := b.rows(ctx, t)
	for _, at := range []string{"own", "holder", "offer", "address.given", "address_given", "move", "member_changed"} {
		b.faults.at = at
		_, err := b.GiveAddress(byAlice, acme, alice.ID, "sales@acme.example", true)
		require.ErrorIs(t, err, errRuleFault, at)
		assert.Equal(t, before, b.rows(ctx, t), at)
		b.quiet(t)
	}
	b.faults.at = ""

	people := b.d.People
	b.d.People = addressesElsewhere{people}
	_, err := b.GiveAddress(byAlice, acme, alice.ID, "sales@acme.example", true)
	require.ErrorIs(t, err, errGivenNotListed)
	b.d.People = people

	got, err := b.GiveAddress(byAlice, acme, alice.ID, "sales@acme.example", true)
	require.NoError(t, err)
	assert.Equal(t, "sales@acme.example alice member", addressesSays(ctx, got))
}
