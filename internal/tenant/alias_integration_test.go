package tenant

import (
	"context"
	"errors"
	"strconv"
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

// lookedFor returns the name a typed address is looked for by, in a sign-in as for an invitation, and the account that
// has it, if any.
func (b *domainsBench) lookedFor(ctx context.Context, address string) (value, userID string, err error) {
	mailbox, domain, _ := strings.Cut(address, "@")
	control, err := b.d.Domains.Control(ctx, domain)
	if err != nil {
		return "", "", err
	}
	if control != nil {
		domain = control.Domain.Domain
	}
	value = mailbox + "@" + domain
	err = b.db.QueryRow(ctx, `
		SELECT user_id FROM identifiers WHERE project_id = $1 AND kind = 'email' AND value = $2 AND state <> 'taken_back'`,
		identity.ProjectOf(ctx).ID, value).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return value, userID, err
}

// opens checks that every one of some typed addresses is one name, and that it is the account's.
func (b *domainsBench) opens(ctx context.Context, t *testing.T, userID, name string, typed ...string) {
	t.Helper()
	for _, address := range typed {
		value, holder, err := b.lookedFor(ctx, address)
		require.NoError(t, err)
		assert.Equal(t, name, value)
		assert.Equal(t, userID, holder, "%s is another's", address)
	}
}

// proves finishes the proof of an address for an account, in the order every part that writes a name keeps: it holds
// the account and then the name of the domain, and only then reads what the domain stands for.
func (b *domainsBench) proves(ctx context.Context, userID, address string) error {
	return b.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := b.people.Lock(ctx, userID); err != nil {
			return err
		}
		_, domain, _ := strings.Cut(address, "@")
		if err := b.d.Domains.HoldName(ctx, domain); err != nil {
			return err
		}
		value, holder, err := b.lookedFor(ctx, address)
		if err != nil || holder == userID {
			return err
		}
		if holder != "" {
			return errors.New("somebody else has the name")
		}
		added, err := b.people.names.Insert(ctx, identity.Identifier{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: identity.KindEmail,
			Value: value, Address: address, Domain: domain, Use: identity.ForSignIn, State: identity.IdentifierActive,
			AddedAtMs: domainsNow, ProvedAtMs: domainsNow,
		})
		if err == nil && !added {
			err = errors.New("the name went to somebody meanwhile")
		}
		return err
	})
}

func TestAnAliasStandsForAnotherAndEnds(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t, domainsConns)
	acme, main, old := b.pair(ctx, t, "acme")
	alice, bob := identity.CallerOf(ctx).UserID, b.account(ctx, t, "bob")
	b.place(ctx, t, acme, b.address(ctx, t, alice, "alice@acme.example"), identity.RoleOwner, identity.PlaceActive)
	b.address(ctx, t, alice, "alice@acme-old.example")
	b.place(ctx, t, acme, b.address(ctx, t, bob, "bob@acme-old.example"), identity.RoleMember, identity.PlaceActive)
	places := []string{b.placeOf(ctx, t, acme, alice), b.placeOf(ctx, t, acme, bob)}

	t.Run("either form is one name while it stands", func(t *testing.T) {
		set, err := b.SetAlias(ctx, old.ID, main.ID, false)
		require.NoError(t, err)
		assert.Equal(t, 1, set.Joined)
		b.opens(ctx, t, alice, "alice@acme.example", "alice@acme.example", "alice@acme-old.example")
		b.opens(ctx, t, bob, "bob@acme.example", "bob@acme.example", "bob@acme-old.example")
		assert.Equal(t, places, []string{b.placeOf(ctx, t, acme, alice), b.placeOf(ctx, t, acme, bob)})
	})
	t.Run("ended, each form is its own", func(t *testing.T) {
		_, err := b.SetAlias(ctx, old.ID, "", false)
		require.NoError(t, err)
		b.opens(ctx, t, alice, "alice@acme.example", "alice@acme.example")
		b.opens(ctx, t, bob, "bob@acme-old.example", "bob@acme-old.example")
		b.opens(ctx, t, "", "bob@acme.example", "bob@acme.example")
		b.opens(ctx, t, "", "alice@acme-old.example", "alice@acme-old.example")
		require.NoError(t, b.proves(ctx, alice, "alice@acme-old.example"), "a name that was joined can be proved again")
		assert.Equal(t, []string{"alice@acme-old.example", "alice@acme.example"}, b.names(ctx, t, alice))
		assert.Equal(t, places, []string{b.placeOf(ctx, t, acme, alice), b.placeOf(ctx, t, acme, bob)})
	})
	t.Run("two people with one name", func(t *testing.T) {
		carol := b.account(ctx, t, "carol")
		b.address(ctx, t, carol, "bob@acme.example")
		b.events.taken()
		_, err := b.SetAlias(ctx, old.ID, main.ID, false)
		refused := domainsRefused(t, err, connect.CodeFailedPrecondition, refusal.DomainAliasNamesHeld)
		details, ok := refused.Detail.(*identitypb.DomainAliasRefusedDetails)
		require.True(t, ok)
		assert.Equal(t, []string{"bob@acme-old.example"}, details.GetAddresses())
		assert.Equal(t, []string{"alice@acme-old.example", "alice@acme.example"}, b.names(ctx, t, alice))
		assert.Equal(t, []string{"bob@acme-old.example"}, b.names(ctx, t, bob))
		assert.Equal(t, []string{"bob@acme.example"}, b.names(ctx, t, carol))
		assert.Empty(t, b.row(ctx, t, old.ID).AliasOfDomainID)
		assert.Empty(t, b.events.taken())
		_, err = b.leaving.Address(ctx, acme, "bob@acme.example", "address", alice)
		require.NoError(t, err)
	})

	older, pending := b.has(ctx, t, acme, "acme-older.example", domainVerified), b.has(ctx, t, acme, "acme-new.example", domainPending)
	_, err := b.SetAlias(ctx, old.ID, main.ID, false)
	require.NoError(t, err)

	t.Run("what cannot stand for another", func(t *testing.T) {
		for name, test := range map[string]struct {
			domain, main string
			reason       refusal.Reason
		}{
			"one for an alias":              {older.ID, old.ID, refusal.DomainAliasInvalid},
			"one that has aliases":          {main.ID, older.ID, refusal.DomainAliasInvalid},
			"one that is not verified":      {pending.ID, main.ID, refusal.DomainNotVerified},
			"one for one that is not":       {older.ID, pending.ID, refusal.DomainNotVerified},
			"one that stands for it itself": {main.ID, old.ID, refusal.DomainAliasInvalid},
		} {
			t.Run(name, func(t *testing.T) {
				_, err := b.SetAlias(ctx, test.domain, test.main, false)
				domainsRefused(t, err, connect.CodeFailedPrecondition, test.reason)
			})
		}
	})
	t.Run("swapped while somebody proves an address", func(t *testing.T) {
		_, err := b.SetAlias(ctx, older.ID, main.ID, false)
		require.NoError(t, err)
		dave := b.account(ctx, t, "dave")
		require.NoError(t, b.meanwhile(ctx, t, func(inside context.Context) error {
			_, err := b.SetAlias(inside, old.ID, main.ID, true)
			return err
		}, func(ctx context.Context) error { return b.proves(ctx, dave, "dave@acme-older.example") }))

		assert.Empty(t, b.row(ctx, t, old.ID).AliasOfDomainID)
		assert.Equal(t, old.ID, b.row(ctx, t, main.ID).AliasOfDomainID)
		assert.Equal(t, old.ID, b.row(ctx, t, older.ID).AliasOfDomainID)
		for userID, name := range map[string]string{alice: "alice", bob: "bob", dave: "dave"} {
			b.opens(ctx, t, userID, name+"@acme-old.example",
				name+"@acme.example", name+"@acme-old.example", name+"@acme-older.example")
		}
		assert.Equal(t, places, []string{b.placeOf(ctx, t, acme, alice), b.placeOf(ctx, t, acme, bob)})
	})
}

func TestAnAliasWhileTwoHoldOneName(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t, domainsConns)
	alice, bob := identity.CallerOf(ctx).UserID, b.account(ctx, t, "bob")

	t.Run("one of the two is taken back, and the other proves both", func(t *testing.T) {
		for i := range 20 {
			company := "round-" + strconv.Itoa(i)
			tenantID, main, old := b.pair(ctx, t, company)
			b.address(ctx, t, alice, "alice@"+main.Domain)
			b.address(ctx, t, bob, "alice@"+old.Domain)
			before := [][]string{b.names(ctx, t, alice), b.names(ctx, t, bob)}
			_, err := b.SetAlias(ctx, old.ID, main.ID, false)
			refused := domainsRefused(t, err, connect.CodeFailedPrecondition, refusal.DomainAliasNamesHeld)
			details, ok := refused.Detail.(*identitypb.DomainAliasRefusedDetails)
			require.True(t, ok)
			assert.Equal(t, []string{"alice@" + old.Domain}, details.GetAddresses())
			assert.Equal(t, before, [][]string{b.names(ctx, t, alice), b.names(ctx, t, bob)})
			assert.Equal(t, old, b.row(ctx, t, old.ID))

			_, err = b.leaving.Address(ctx, tenantID, "alice@"+old.Domain, "address", alice)
			require.NoError(t, err)
			alias := func() error { return b.aliased(ctx, old, main) }
			proof := func() error { return b.proves(ctx, alice, "alice@"+old.Domain) }
			switch i % 4 {
			case 0:
				require.NoError(t, alias())
				require.NoError(t, proof())
			case 1:
				require.NoError(t, proof())
				require.NoError(t, alias())
			default:
				assert.Equal(t, []error{nil, nil}, domainsAtOnce(alias, proof))
			}
			b.opens(ctx, t, alice, "alice@"+main.Domain, "alice@"+main.Domain, "alice@"+old.Domain)
			var held int
			require.NoError(t, b.db.QueryRow(ctx, `
				SELECT count(*) FROM identifiers
				WHERE project_id = $1 AND domain IN ($2, $3) AND state <> 'taken_back'`,
				main.ProjectID, main.Domain, old.Domain).Scan(&held))
			assert.Equal(t, 1, held, "nobody holds it twice")
		}
	})
	t.Run("a place that moved to the name that stays", func(t *testing.T) {
		acme, main, old := b.pair(ctx, t, "acme")
		beta := b.company(ctx, t, "Beta")
		carol := b.account(ctx, t, "carol")
		stays, goes := b.address(ctx, t, carol, "carol@acme.example"), b.address(ctx, t, carol, "carol@acme-old.example")
		b.place(ctx, t, beta, stays, identity.RoleGuest, identity.PlaceActive)
		b.place(ctx, t, acme, goes, identity.RoleMember, identity.PlaceActive)
		opens := func(t *testing.T) {
			t.Helper()
			for tenantID, role := range map[string]string{acme: identity.RoleMember, beta: identity.RoleGuest} {
				assert.Equal(t, role+" active "+stays.ID, b.placeOf(ctx, t, tenantID, carol))
			}
			b.opens(ctx, t, carol, "carol@acme.example", "carol@acme.example")
		}

		require.NoError(t, b.aliased(ctx, old, main))
		opens(t)
		b.opens(ctx, t, carol, "carol@acme.example", "carol@acme-old.example")
		_, err := b.SetAlias(ctx, old.ID, "", false)
		require.NoError(t, err)
		opens(t)
		b.opens(ctx, t, "", "carol@acme-old.example", "carol@acme-old.example")
	})
}

// aliased makes a domain an alias, and asks again for as long as an address on it changes meanwhile.
func (b *domainsBench) aliased(ctx context.Context, domain, main identity.Domain) error {
	for {
		_, err := b.SetAlias(ctx, domain.ID, main.ID, false)
		var refused *identity.Refusal
		if !errors.As(err, &refused) || refused.Code != connect.CodeAborted {
			return err
		}
	}
}
