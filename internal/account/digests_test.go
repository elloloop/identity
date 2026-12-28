package account

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// newNamesReading makes a service that reads names and has no database, in a project that keeps only a digest of a work
// address. Acme's domain is acme.example, and acme.test is another name of it.
func newNamesReading(t *testing.T) (*Service, *namesKeys, context.Context) {
	t.Helper()
	acme := &identity.Controller{TenantID: "tenant-acme", DomainID: "domain-1", Domain: "acme.example"}
	keys := &namesKeys{newest: 1, oldest: 1}
	s := New(Deps{
		Rules:   &profileRules{by: map[string]*identity.Controller{"acme.example": acme, "acme.test": acme}},
		Digests: keys, PublicMail: namesPublicMail{},
	})
	return s, keys, namesDigested(identity.WithProject(t.Context(), identity.Project{ID: "project"}))
}

func TestKept(t *testing.T) {
	t.Parallel()
	s, keys, ctx := newNamesReading(t)
	keepsAll := namesWays(ctx, func(ways *identity.ProjectWays) { ways.AddressesKept = "all" })
	read := func(kind, typed string) identity.Name {
		n, err := s.Typed(ctx, kind, typed)
		require.NoError(t, err)
		return n
	}
	digest := func(version int32) identity.Name {
		return identity.Name{
			Kind: identity.KindEmail, Value: namesDigest(version, "alice@acme.example"), Domain: "acme.example", KeyVersion: version,
		}
	}
	first := digest(2)
	first.Before = digest(1).Value
	atGoogle := func(version int32, domain string) identity.Name {
		n := namesAtGoogle("1001", "@"+domain)
		n.Address, n.KeyVersion = namesDigest(version, "alice@acme.example"), version
		return n
	}

	for _, tc := range []struct {
		name string
		ctx  context.Context
		of   identity.Name
	}{
		{"a project that keeps all", keepsAll, read(identity.KindEmail, "alice@acme.example")},
		{"a public address", ctx, read(identity.KindEmail, "alice+news@example.com")},
		{"a phone", ctx, read(identity.KindPhone, "+15550100")},
		{"a username", ctx, read(identity.KindUsername, "alice")},
		{"a username with a domain", ctx, read(identity.KindUsername, "alice@acme.example")},
		{"an account that names a public address", ctx, namesAtGoogle("1001", "alice@gmail.com")},
		{"an account that names none", ctx, namesAtGoogle("1001", "")},
		{"one that is kept already", ctx, digest(1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forms, err := s.Kept(tc.ctx, tc.of)
			require.NoError(t, err)
			assert.Equal(t, []identity.Name{tc.of}, forms)
		})
	}

	work := read(identity.KindEmail, "Alice+news@acme.example")
	forms, err := s.Kept(ctx, work)
	require.NoError(t, err)
	assert.Equal(t, []identity.Name{digest(1)}, forms, "under one key")
	forms, err = s.Kept(ctx, namesAtGoogle("1001", "Alice+news@acme.test"))
	require.NoError(t, err)
	assert.Equal(t, []identity.Name{atGoogle(1, "acme.test")}, forms, "an account names it on another name of the domain")

	keys.add()
	forms, err = s.Kept(ctx, work)
	require.NoError(t, err)
	assert.Equal(t, []identity.Name{first, digest(1)}, forms, "under two keys, the newest first, which says the other")
	forms, err = s.Kept(ctx, first)
	require.NoError(t, err)
	assert.Equal(t, []identity.Name{first, digest(1)}, forms, "what a proof keeps says both forms again")
	forms, err = s.Kept(ctx, namesAtGoogle("1001", "alice@acme.example"))
	require.NoError(t, err)
	assert.Equal(t, []identity.Name{atGoogle(2, "acme.example"), atGoogle(1, "acme.example")}, forms)

	keys.fails = errors.New("the keys cannot be opened")
	for _, n := range []identity.Name{work, namesAtGoogle("1001", "alice@acme.example")} {
		forms, err = s.Kept(ctx, n)
		require.ErrorIs(t, err, keys.fails)
		requireProfileFault(t, err)
		assert.Empty(t, forms)
		assert.NotContains(t, err.Error(), "alice")
	}
}

func TestKeptAsDigest(t *testing.T) {
	t.Parallel()
	digests := identity.ProjectWays{AddressesKept: keptDigestOfWork}
	for _, tc := range []struct {
		name string
		of   identity.Name
		want bool
	}{
		{"an address", identity.Name{Kind: identity.KindEmail, Value: "alice@acme.example"}, true},
		{"a digest", identity.Name{Kind: identity.KindEmail, Value: "digest"}, false},
		{"an account at a provider", namesAtGoogle("1001", "alice@acme.example"), true},
		{"an account at a provider that names none", namesAtGoogle("1001", ""), false},
		{"an account at a company", identity.Name{Kind: identity.KindCompany, Value: "subject", Address: "alice@acme.example"}, true},
		{"a phone", identity.Name{Kind: identity.KindPhone, Value: "+15550100", Address: "+15550100"}, false},
		{"a username", identity.Name{Kind: identity.KindUsername, Value: "alice@acme.example", Address: "alice@acme.example"}, false},
	} {
		assert.Equal(t, tc.want, keptAsDigest(digests, tc.of, false), "%s at work", tc.name)
		assert.False(t, keptAsDigest(digests, tc.of, true), "%s at a public provider", tc.name)
		assert.False(t, keptAsDigest(identity.ProjectWays{AddressesKept: "all"}, tc.of, false), "%s in a project that keeps all", tc.name)
	}
}

func TestValues(t *testing.T) {
	t.Parallel()
	s, keys, ctx := newNamesReading(t)
	keys.add()
	for _, tc := range []struct {
		name, kind, typed string
		want              []string
	}{
		{"one", identity.KindEmail, "alice@example.com", []string{"alice@example.com"}},
		{"one that is mailed otherwise", identity.KindEmail, "alice+news@example.com", []string{"alice@example.com", "alice+news@example.com"}},
		{"under two keys", identity.KindEmail, "alice@acme.test", []string{namesDigest(2, "alice@acme.example"), namesDigest(1, "alice@acme.example")}},
		{"a phone", identity.KindPhone, "+15550100", []string{"+15550100"}},
		{"a username", identity.KindUsername, "alice", []string{"alice"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, err := s.Typed(ctx, tc.kind, tc.typed)
			require.NoError(t, err)
			values, err := s.Values(ctx, n)
			require.NoError(t, err)
			assert.Equal(t, tc.want, values)
		})
	}
	keys.fails = errors.New("the keys cannot be opened")
	_, err := s.Values(ctx, identity.Name{Kind: identity.KindEmail, Value: "alice@acme.example", Domain: "acme.example"})
	require.ErrorIs(t, err, keys.fails)
}

func TestDigests(t *testing.T) {
	t.Parallel()
	s, keys, ctx := newNamesReading(t)
	digest := func(version int32) []byte { return []byte(namesDigest(version, "alice@acme.example")) }

	found, err := s.Digests(ctx, "Alice+news@acme.test")
	require.NoError(t, err)
	assert.Equal(t, [][]byte{digest(1)}, found, "a work address")
	found, err = s.Digests(ctx, "alice@example.com")
	require.NoError(t, err)
	assert.Empty(t, found, "a public one")
	found, err = s.Digests(namesWays(ctx, func(ways *identity.ProjectWays) { ways.AddressesKept = "all" }), "alice@acme.example")
	require.NoError(t, err)
	assert.Empty(t, found, "a project that keeps every address")
	keys.add()
	found, err = s.Digests(ctx, "alice@acme.example")
	require.NoError(t, err)
	assert.Equal(t, [][]byte{digest(2), digest(1)}, found, "two keys")

	_, err = s.Digests(ctx, "+15550100")
	requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.IdentifierInvalid)
	keys.fails = errors.New("the keys cannot be opened")
	_, err = s.Digests(ctx, "alice@acme.example")
	require.ErrorIs(t, err, keys.fails)
}

func TestHoldName(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	// holds takes a name and, while it is held, says what of others has to wait.
	holds := func(t *testing.T, ctx context.Context, n identity.Name, others ...identity.Name) (forms []identity.Name, waiting []bool) {
		t.Helper()
		w.within(ctx, t, func(held context.Context) error {
			var err error
			forms, err = w.s.holdName(held, n)
			require.NoError(t, err)
			for _, other := range others {
				waiting = append(waiting, w.waits(ctx, t, func(ctx context.Context) error { return w.s.d.Identifiers.Hold(ctx, other) }))
			}
			return nil
		})
		return forms, waiting
	}
	digest := func(version int32) identity.Name {
		return namesKeptAs(version, "alice@acme.example").Name()
	}
	// proved is the first form under version, as a proof keeps it while the key from before lives.
	proved := func(version int32) identity.Name {
		n := digest(version)
		n.Before = digest(version - 1).Value
		return n
	}

	alice, bob := w.email(ctx, t, "alice@acme.example"), w.email(ctx, t, "bob@acme.example")
	forms, waiting := holds(t, ctx, alice, alice, bob)
	assert.Equal(t, []identity.Name{alice}, forms, "kept as it is")
	assert.Equal(t, []bool{true, false}, waiting, "nobody else gives this name away, and any other")

	ctx = namesDigested(ctx)
	w.keys.add()
	forms, waiting = holds(t, ctx, alice, digest(1), digest(2))
	assert.Equal(t, []identity.Name{proved(2), digest(1)}, forms, "under two keys")
	assert.Equal(t, []bool{true, false}, waiting, "it is the form under the oldest key that is held")

	forms, waiting = holds(t, ctx, proved(2), digest(1), digest(2))
	assert.Equal(t, []identity.Name{proved(2), digest(1)}, forms, "a digest that says the one from before")
	assert.Equal(t, []bool{true, false}, waiting, "it holds what an address does that is typed now")

	refused := func(t *testing.T, n identity.Name) {
		t.Helper()
		err := w.db.InTx(ctx, func(ctx context.Context) error {
			_, err := w.s.holdName(ctx, n)
			return err
		})
		requireProfileRefusal(t, err, connect.CodeAborted, refusal.IdentifierNotProved)
	}
	refused(t, digest(1))
	refused(t, digest(2)) // Somebody else may have it under the key from before.
	w.keys.onHold = w.keys.add
	refused(t, alice)

	w.keys.oldest, w.keys.newest = 1, 1
	w.keys.onHold = w.keys.add
	forms, _ = holds(t, ctx, alice)
	assert.Equal(t, []identity.Name{proved(2), digest(1)}, forms, "the first key gets a second beside it while the name is held")

	w.keys.oldest = 2
	forms, _ = holds(t, ctx, digest(2))
	assert.Equal(t, []identity.Name{digest(2)}, forms, "the only key that lives")
	refused(t, proved(2)) // It was proved while the other one lived, whose lock nobody takes any more.

	w.keys.fails = errors.New("the keys cannot be opened")
	err := w.db.InTx(ctx, func(ctx context.Context) error {
		_, err := w.s.holdName(ctx, alice)
		return err
	})
	require.ErrorIs(t, err, w.keys.fails)
}

func TestHoldNameHoldsHowAddressesAreKept(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	hold := func(ctx context.Context, n identity.Name) (forms []identity.Name, err error) {
		err = w.db.InTx(ctx, func(ctx context.Context) error {
			forms, err = w.s.holdName(ctx, n)
			return err
		})
		return forms, err
	}
	alice := w.email(ctx, t, "alice@acme.example")
	for _, tc := range []struct {
		name string
		of   identity.Name
		want int
	}{
		{"a work address", alice, 1},
		{"an account at a provider that names one", namesAtGoogle("1001", "alice@acme.example"), 1},
		{"a public address", w.email(ctx, t, "alice@example.com"), 0},
		{"an account at a provider that names none", namesAtGoogle("1002", ""), 0},
		{"a phone", w.typed(ctx, t, identity.KindPhone, "+15550100"), 0},
		{"a username", w.typed(ctx, t, identity.KindUsername, "alice"), 0},
	} {
		forms, err := hold(ctx, tc.of)
		require.NoError(t, err, tc.name)
		assert.Equal(t, []identity.Name{tc.of}, forms, tc.name)
		assert.Equal(t, tc.want, w.keys.held(), "%s, in a project that keeps every address", tc.name)
	}

	// The project begins to keep digests after the name was read, and before its settings are held.
	w.keys.settled = namesDigested
	_, err := hold(ctx, alice)
	requireProfileRefusal(t, err, connect.CodeAborted, refusal.IdentifierNotProved)
	forms, err := hold(ctx, namesAtGoogle("1001", "alice@acme.example"))
	require.NoError(t, err, "the account at the provider is held by its own name, which stays")
	require.Len(t, forms, 1)
	assert.Equal(t, namesDigest(1, "alice@acme.example"), forms[0].Address)
	assert.EqualValues(t, 1, forms[0].KeyVersion)
	forms, err = hold(ctx, w.email(ctx, t, "alice@example.com"))
	require.NoError(t, err)
	assert.Equal(t, "alice@example.com", forms[0].Value)
}

func TestSweepOldKeys(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	ctx = namesDigested(ctx)
	acme := w.company(ctx, t, "Acme", "acme.example")
	w.keys.add()
	alice := w.person(ctx, t, identity.User{}, namesKeptAs(1, "alice@acme.example"))
	old := w.names(ctx, t, alice)[namesDigest(1, "alice@acme.example")]
	bob := w.person(ctx, t, identity.User{}, namesKeptAs(2, "bob@acme.example"), profileEmail("bob@example.com"))
	carol := w.person(ctx, t, identity.User{}, profileEmail("carol@example.com"))
	carols := w.gives(ctx, t, carol, namesKeptAs(1, "carol@beta.example"))

	taken, err := w.s.SweepOldKeys(ctx)
	require.NoError(t, err)
	assert.Zero(t, taken, "both keys live")

	w.keys.ending = 2
	w.places.fails = func(which identity.Places) error {
		if which.UserID == carol {
			return errors.New("the company is away")
		}
		return nil
	}
	taken, err = w.s.SweepOldKeys(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, taken, "one fails, and the other goes")
	assert.Equal(t, identity.IdentifierTakenBack, w.stateOf(ctx, t, old.ID))
	assert.Equal(t, identity.IdentifierActive, w.stateOf(ctx, t, carols))
	assert.Len(t, w.names(ctx, t, bob), 2, "what is under the newest key stays, and what is kept as it is")
	last, err := w.s.d.Identifiers.LastHolder(ctx, []string{old.Value}, 0)
	require.NoError(t, err)
	assert.Equal(t, alice, last, "a password finds the account for a while, as after any address a company takes back")
	assert.Equal(t, acme, profileRead[string](ctx, t, w.db, `SELECT taken_back_by_tenant_id FROM identifiers WHERE id = $1`, old.ID))
	assert.Equal(t, []identity.Places{{UserID: alice, IdentifierID: old.ID}}, w.places.paused)
	assert.Equal(t, []string{old.ID}, w.ended.read(&w.ended.appPasswords))
	assert.Equal(t, []string{old.ID}, w.ended.read(&w.ended.unproved))
	assert.Equal(t, identity.StatusActive, w.account(ctx, t, alice).Status, "nobody decided to close it")
	left := w.logs.FilterMessage("account_without_way_in").All()
	require.Len(t, left, 1)
	assert.Equal(t, alice, left[0].ContextMap()["user_id"])
	failed := w.logs.FilterMessage("old_digest_not_taken_back").All()
	require.Len(t, failed, 1)
	assert.Equal(t, carol, failed[0].ContextMap()["user_id"])

	w.places.fails = nil
	taken, err = w.s.SweepOldKeys(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, taken, "the next run takes what failed")
	assert.Equal(t, "carol@example.com", w.mainOf(ctx, t, carol))
	assert.Len(t, w.logs.FilterMessage("account_without_way_in").All(), 1, "the account has another address")
	taken, err = w.s.SweepOldKeys(ctx)
	require.NoError(t, err)
	assert.Zero(t, taken, "nothing is left")

	w.keys.fails = errors.New("the settings are away")
	_, err = w.s.SweepOldKeys(ctx)
	require.ErrorIs(t, err, w.keys.fails)
}

func TestSweepOldKeysPageAfterPage(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	ctx = namesDigested(ctx)
	w.keys.add()
	w.keys.ending = 2
	alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
	for n := range oldKeysAtOnce + 1 {
		w.gives(ctx, t, alice, namesKeptAs(1, fmt.Sprintf("alice.%d@acme.example", n)))
	}
	taken, err := w.s.SweepOldKeys(ctx)
	require.NoError(t, err)
	assert.Equal(t, oldKeysAtOnce+1, taken)
	assert.Len(t, w.names(ctx, t, alice), 1)
	for _, line := range w.logs.All() {
		assert.False(t, strings.Contains(fmt.Sprint(line.ContextMap()), "@"), "no address is in the log")
	}
}

func TestEndOnOldKey(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	ctx = namesDigested(ctx)
	w.keys.add()
	alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
	read := w.live(ctx, t, alice, w.gives(ctx, t, alice, namesKeptAs(1, "alice@acme.example")))
	for name, row := range map[string]identity.Identifier{
		"proved meanwhile, and so under the newest key": w.live(ctx, t, alice, w.gives(ctx, t, alice, namesKeptAs(2, "alice@beta.example"))),
		"kept as it is": w.live(ctx, t, alice, w.gives(ctx, t, alice, profileEmail("alice@acme.test"))),
		"gone":          {ID: identity.NewID(), UserID: alice},
	} {
		ended, err := w.s.endOnOldKey(ctx, row, 2)
		require.NoError(t, err, name)
		assert.False(t, ended, name)
	}
	assert.Empty(t, w.places.paused)
	ended, err := w.s.endOnOldKey(ctx, read, 2)
	require.NoError(t, err)
	assert.True(t, ended)
	assert.Empty(t, profileRead[string](ctx, t, w.db, `SELECT taken_back_by_tenant_id FROM identifiers WHERE id = $1`, read.ID),
		"no company has the domain")
}
