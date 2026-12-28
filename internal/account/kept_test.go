package account

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// keeps has a company keep an address for nobody in a transaction of its own. also is the same address on the other
// names of its domain.
func (w *namesWorld) keeps(ctx context.Context, t *testing.T, tenantID, address, note string, also ...string) (*identity.KeptAddress, bool) {
	t.Helper()
	name := w.email(ctx, t, address)
	var kept *identity.KeptAddress
	var changed bool
	w.within(ctx, t, func(ctx context.Context) error {
		if _, err := w.s.d.Companies.Lock(ctx, tenantID); err != nil {
			return err
		}
		var err error
		kept, changed, err = w.s.KeepAddress(ctx, name, also, identity.KeptAddress{
			ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Note: note, KeptBy: "admin",
			CreatedAtMs: w.clock.Load(), UpdatedAtMs: w.clock.Load(),
		})
		return err
	})
	return kept, changed
}

// frees has a company keep an address no longer, and returns what it kept.
func (w *namesWorld) frees(ctx context.Context, t *testing.T, tenantID, address string) *identity.KeptAddress {
	t.Helper()
	name := w.email(ctx, t, address)
	var freed *identity.KeptAddress
	w.within(ctx, t, func(ctx context.Context) (err error) {
		freed, err = w.s.FreeAddress(ctx, tenantID, name)
		return err
	})
	return freed
}

// nobodys returns the company that keeps a name for nobody, or nothing.
func (w *namesWorld) nobodys(ctx context.Context, t *testing.T, n identity.Name) string {
	t.Helper()
	kept, err := w.s.KeptForNobody(ctx, n)
	require.NoError(t, err)
	if kept == nil {
		return ""
	}
	return kept.TenantID
}

func requireAddressKept(t *testing.T, err error) {
	t.Helper()
	requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.AddressKept)
}

func TestKeepAddress(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example", "acme.test")
	digested := namesDigested(ctx)

	t.Run("nobody gets it from then on", func(t *testing.T) {
		kept, changed := w.keeps(ctx, t, acme, "Help+desk@acme.test", "The desk")
		require.NotNil(t, kept)
		assert.True(t, changed)
		assert.Equal(t, identity.KeptAddress{
			ProjectID: identity.ProjectOf(ctx).ID, TenantID: acme, Value: "help@acme.example", Address: "help@acme.example",
			Domain: "acme.example", Note: "The desk", KeptBy: "admin", CreatedAtMs: profileStart, UpdatedAtMs: profileStart,
		}, *kept, "it is kept once, under the main name of the domain")
		for _, spelled := range []string{"help@acme.example", "HELP@acme.example", "help+me@acme.example", "help@acme.test"} {
			address := w.email(ctx, t, spelled)
			assert.Equal(t, acme, w.nobodys(ctx, t, address), spelled)

			before := w.accounts(ctx, t)
			_, err := w.makes(ctx, identity.NewAccount{Names: []identity.Name{address}})
			requireAddressKept(t, err)
			_, err = w.makes(ctx, identity.NewAccount{Names: []identity.Name{address}, PasswordHash: "a hash", Unproved: true})
			requireAddressKept(t, err)
			_, err = w.makes(ctx, identity.NewAccount{Names: []identity.Name{address}, TenantID: acme})
			requireAddressKept(t, err)
			assert.Equal(t, before, w.accounts(ctx, t), "no account is left without a name")

			alice := w.person(ctx, t, identity.User{})
			_, err = w.adds(ctx, alice, address, identity.ForSignIn)
			requireAddressKept(t, err)
			for _, atOnce := range []bool{true, false} {
				_, _, err = w.offers(ctx, alice, address, acme, atOnce, false)
				requireAddressKept(t, err)
			}
			_, _, err = w.givesName(ctx, alice, address, acme)
			requireAddressKept(t, err)
			assert.Empty(t, w.names(ctx, t, alice), spelled)
		}
	})

	t.Run("nor does an account at a provider that names it", func(t *testing.T) {
		_, err := w.makes(ctx, identity.NewAccount{Names: []identity.Name{namesAtGoogle("1001", "help@acme.example")}})
		requireAddressKept(t, err)
		assert.Equal(t, acme, w.nobodys(ctx, t, namesAtGoogle("1002", "help@acme.example")))
		assert.Empty(t, w.nobodys(ctx, t, namesAtGoogle("help@acme.example", "")), "what a provider calls an account is no address")
	})

	t.Run("again, with another note and with the same one", func(t *testing.T) {
		w.keeps(ctx, t, acme, "sales@acme.example", "One")
		w.clock.Add(1)
		defer w.clock.Add(-1)
		kept, changed := w.keeps(ctx, t, acme, "sales@acme.example", "Two")
		assert.True(t, changed)
		assert.Equal(t, "Two", kept.Note)
		assert.Equal(t, profileStart, kept.CreatedAtMs)
		assert.Equal(t, profileStart+1, kept.UpdatedAtMs)
		same, changed := w.keeps(ctx, t, acme, "sales@acme.example", "Two")
		assert.False(t, changed)
		assert.Equal(t, kept, same)
	})

	t.Run("one that somebody has", func(t *testing.T) {
		for _, state := range []string{identity.IdentifierActive, identity.IdentifierOffered, identity.IdentifierSuspended} {
			address := "is-" + state + "@acme.example"
			holder := w.person(ctx, t, identity.User{}, profileEmail(address, profileState(state)))
			before := w.names(ctx, t, holder)
			kept, changed := w.keeps(ctx, t, acme, address, "")
			assert.Nil(t, kept, state)
			assert.False(t, changed, state)
			assert.Equal(t, before, w.names(ctx, t, holder), state)
			assert.Empty(t, w.nobodys(ctx, t, w.email(ctx, t, address)), state)
		}
	})

	t.Run("one that somebody has on another name of its domain", func(t *testing.T) {
		w.gives(ctx, t, w.person(ctx, t, identity.User{}), profileName(identity.Identifier{
			Kind: identity.KindProvider, Source: "google", Value: "1003", Address: "jobs@acme.test", Domain: "acme.test",
		}))
		kept, _ := w.keeps(ctx, t, acme, "jobs@acme.example", "", "jobs@acme.test")
		assert.Nil(t, kept)
	})

	t.Run("one that somebody only typed", func(t *testing.T) {
		mallory := w.person(ctx, t, identity.User{PasswordHash: "a hash"}, profileEmail("press@acme.example", profileUnproved))
		kept, changed := w.keeps(ctx, t, acme, "press@acme.example", "")
		require.NotNil(t, kept)
		assert.True(t, changed)
		assert.Empty(t, w.names(ctx, t, mallory))
		assert.Equal(t, "a hash", w.account(ctx, t, mallory).PasswordHash, "the account stays")
		assert.Len(t, w.linesAbout(ctx, t, auditVoided, mallory), 1)
	})

	t.Run("a code that is on its way there opens nothing any more", func(t *testing.T) {
		w.keeps(ctx, t, acme, "info@acme.example", "")
		assert.Contains(t, w.ended.read(&w.ended.proofs), "info@acme.example")
	})

	t.Run("in a project that keeps only a digest", func(t *testing.T) {
		kept, changed := w.keeps(digested, t, acme, "digest@acme.example", "")
		require.NotNil(t, kept)
		assert.True(t, changed)
		assert.Equal(t, namesDigest(1, "digest@acme.example"), kept.Value)
		assert.Equal(t, int32(1), kept.ValueKeyVersion)
		assert.Equal(t, "digest@acme.example", kept.Address, "the company sees what it keeps")
		assert.Equal(t, acme, w.nobodys(digested, t, w.email(ctx, t, "digest+tag@acme.test")))
		assert.Equal(t, acme, w.nobodys(digested, t, namesAtGoogle("1004", "digest@acme.example")))
		_, err := w.makes(digested, identity.NewAccount{Names: []identity.Name{w.email(ctx, t, "digest@acme.example")}})
		requireAddressKept(t, err)
		assert.NotNil(t, w.frees(digested, t, acme, "digest@acme.example"))
		assert.Empty(t, w.nobodys(digested, t, w.email(ctx, t, "digest@acme.example")))
	})

	t.Run("a number and a name without an address", func(t *testing.T) {
		assert.Empty(t, w.nobodys(ctx, t, w.typed(ctx, t, identity.KindPhone, "+15550100")))
		assert.Empty(t, w.nobodys(ctx, t, w.typed(ctx, t, identity.KindUsername, "help")))
	})
}

func TestFreeAddress(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	acme, beta := w.company(ctx, t, "Acme", "acme.example"), w.company(ctx, t, "Beta", "beta.example")
	kept, _ := w.keeps(ctx, t, acme, "help@acme.example", "")
	help := w.email(ctx, t, "help@acme.example")

	assert.Nil(t, w.frees(ctx, t, beta, "help@acme.example"), "another company frees nothing")
	assert.Equal(t, acme, w.nobodys(ctx, t, help))
	assert.Equal(t, kept, w.frees(ctx, t, acme, "Help+me@acme.example"))
	assert.Empty(t, w.nobodys(ctx, t, help))
	assert.Nil(t, w.frees(ctx, t, acme, "help@acme.example"), "it is kept no more")
	u, err := w.makes(ctx, identity.NewAccount{Names: []identity.Name{help}})
	require.NoError(t, err)
	assert.Equal(t, u.ID, w.holderOf(ctx, t, help))
}

func TestKeepElsewhere(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		stay bool
		on   map[string][]string
	}{
		{"a domain that becomes another name", false, map[string][]string{"acme.example": nil, "acme.test": {"help", "sales"}}},
		{"a domain that is another name no more", true, map[string][]string{"acme.example": {"help", "sales"}, "acme.test": {"help", "sales"}}},
	} {
		for kind, in := range map[string]func(context.Context) context.Context{
			"as it is": func(ctx context.Context) context.Context { return ctx }, "as a digest": namesDigested,
		} {
			t.Run(tc.name+", kept "+kind, func(t *testing.T) {
				t.Parallel()
				w, ctx := newNamesWorld(t)
				ctx = in(ctx)
				acme, beta := w.company(ctx, t, "Acme", "acme.example"), w.company(ctx, t, "Beta", "beta.example")
				w.company(ctx, t, "Acme again", "acme.test")
				w.keeps(ctx, t, acme, "help@acme.example", "The desk")
				w.keeps(ctx, t, acme, "sales@acme.example", "")
				w.keeps(ctx, t, beta, "help@beta.example", "")

				w.within(ctx, t, func(ctx context.Context) error {
					return w.s.KeepElsewhere(ctx, acme, "acme.example", "acme.test", tc.stay)
				})

				for domain, mailboxes := range tc.on {
					rows, err := store.NewKeptAddresses(w.db).On(ctx, acme, domain)
					require.NoError(t, err)
					var has []string
					for _, row := range rows {
						has = append(has, row.Address)
						assert.Equal(t, acme, w.nobodys(ctx, t, identity.Name{
							Kind: identity.KindEmail, Value: row.Address, Address: row.Address, Domain: domain,
						}), "it is found by what somebody types")
					}
					var want []string
					for _, mailbox := range mailboxes {
						want = append(want, mailbox+"@"+domain)
					}
					assert.Equal(t, want, has, domain)
				}
				assert.Equal(t, beta, w.nobodys(ctx, t, w.email(ctx, t, "help@beta.example")))
			})
		}
	}
}

func TestKeepNone(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	acme, beta := w.company(ctx, t, "Acme", "acme.example"), w.company(ctx, t, "Beta", "beta.example")
	w.keeps(ctx, t, acme, "help@acme.example", "")
	w.keeps(ctx, t, beta, "help@beta.example", "")
	w.within(ctx, t, func(ctx context.Context) error { return w.s.KeepNone(ctx, acme, "acme.example") })
	w.within(ctx, t, func(ctx context.Context) error { return w.s.KeepNone(ctx, acme, "beta.example") })
	assert.Empty(t, w.nobodys(ctx, t, w.email(ctx, t, "help@acme.example")))
	assert.Equal(t, beta, w.nobodys(ctx, t, w.email(ctx, t, "help@beta.example")))
}

func TestGiveName(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example", "acme.test")
	owner := w.person(ctx, t, identity.User{})
	robot := func(t *testing.T) string {
		t.Helper()
		return w.person(ctx, t, identity.User{Kind: identity.UserKindNonHuman, OwnerUserID: owner})
	}
	gives := func(t *testing.T, identityID, address string) (*identity.Identifier, bool) {
		t.Helper()
		given, changed, err := w.givesName(ctx, identityID, w.email(ctx, t, address), acme)
		require.NoError(t, err)
		return given, changed
	}

	t.Run("it has it at once, and nobody signs in with it", func(t *testing.T) {
		id := robot(t)
		given, changed := gives(t, id, "Builds@acme.test")
		require.NotNil(t, given)
		assert.True(t, changed)
		assert.Equal(t, w.live(ctx, t, id, given.ID), *given)
		assert.Equal(t, "builds@acme.example", given.Value)
		assert.Equal(t, identity.ForName, given.Use)
		assert.Equal(t, identity.IdentifierActive, given.State)
		assert.Equal(t, acme, given.OfferedByTenantID)
		assert.Zero(t, given.ProvedAtMs)

		same, changed := gives(t, id, "builds@acme.example")
		assert.False(t, changed)
		assert.Equal(t, given, same)
	})

	t.Run("a second one on the same domain", func(t *testing.T) {
		id := robot(t)
		gives(t, id, "first@acme.example")
		before := w.names(ctx, t, id)
		for _, address := range []string{"second@acme.example", "second@acme.test"} {
			_, _, err := w.givesName(ctx, id, w.email(ctx, t, address), acme)
			requireProfileRefusal(t, err, connect.CodeAlreadyExists, refusal.AddressHeld)
		}
		assert.Equal(t, before, w.names(ctx, t, id))
	})

	t.Run("one that somebody has", func(t *testing.T) {
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@acme.example"))
		id := robot(t)
		given, changed := gives(t, id, "alice@acme.example")
		assert.Nil(t, given)
		assert.False(t, changed)
		assert.Empty(t, w.names(ctx, t, id))
		assert.Equal(t, alice, w.holderOf(ctx, t, w.email(ctx, t, "alice@acme.example")))
	})

	t.Run("one that somebody only typed", func(t *testing.T) {
		mallory := w.person(ctx, t, identity.User{}, profileEmail("deploys@acme.example", profileUnproved))
		given, _ := gives(t, robot(t), "deploys@acme.example")
		require.NotNil(t, given)
		assert.Empty(t, w.names(ctx, t, mallory))
	})
}

// givesName has a company give a non-human identity an address as its name, in a transaction of its own with both locked.
func (w *namesWorld) givesName(ctx context.Context, identityID string, address identity.Name, tenantID string) (given *identity.Identifier, changed bool, err error) {
	err = w.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := w.s.Lock(ctx, identityID); err != nil {
			return err
		}
		if _, err := w.s.d.Companies.Lock(ctx, tenantID); err != nil {
			return err
		}
		given, changed, err = w.s.GiveName(ctx, identityID, address, tenantID)
		return err
	})
	return given, changed, err
}
