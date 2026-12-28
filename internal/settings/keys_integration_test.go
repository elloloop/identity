package settings_test

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// auditedKeys stands for the part that keeps the audit list.
type auditedKeys struct{ identity.Events }

func (auditedKeys) Audit(context.Context, ...identity.AuditEvent) error { return nil }

// noScopes stands for the sections of a project this package does not read.
type noScopes struct{}

func (noScopes) Forget(string) {}

func (noScopes) Into(ctx context.Context, _ string) (context.Context, error) { return ctx, nil }

// digestProject is a project that keeps digests, with the parts that write them: a real database and the stores. The
// clock is the test's, and so is what encrypts the keys.
type digestProject struct {
	settings *settings.Service
	names    *store.Identifiers
	projects *store.Projects
	seals    settings.Seals
	db       *store.DB
	id       string
	nowMs    atomic.Int64
}

func newDigestProject(t *testing.T, accounts int) (*digestProject, context.Context) {
	t.Helper()
	db := settings.KeysDatabase(t)
	ctx := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, accounts)
	p := &digestProject{
		names: store.NewIdentifiers(db), projects: store.NewProjects(db), seals: settings.KeysSeals(),
		db: db, id: identity.ProjectOf(ctx).ID,
	}
	p.nowMs.Store(identity.NowMs())
	p.settings = settings.New(settings.Deps{
		DB: db, Projects: p.projects, Names: p.names, Events: auditedKeys{}, Seals: p.seals, Scopes: noScopes{},
		Host:     settings.Defaults(),
		LookFits: func(identity.ProjectLook) error { return nil },
		Record:   func(string, string) string { return "" },
	})
	settings.KeysClock(p.settings, p.nowMs.Load)

	_, err := p.settings.Save(ctx, p.id, 0, `{"ways":{"addresses_kept":"digest_of_work","own_addresses":"public_mail",
		"address_in_tokens":false,"addresses_listed":false}}`)
	require.NoError(t, err)
	return p, ctx
}

// write keeps an address of the nth account in the form it is written in now, in a transaction of its own, and returns
// the version of the key.
func (p *digestProject) write(ctx context.Context, id, address string, n int) (version int32, err error) {
	err = p.db.InTx(ctx, func(ctx context.Context) error {
		ctx, err := p.settings.Hold(ctx)
		if err != nil {
			return err
		}
		forms, newest, err := p.settings.Digests(ctx, address)
		if err != nil {
			return err
		}
		version = newest
		added, err := p.names.Insert(ctx, identity.Identifier{
			ID: id, ProjectID: p.id, UserID: storetest.AccountID(ctx, n), Kind: identity.KindEmail,
			Value: forms[0], Domain: "acme.example", Use: identity.ForSignIn, State: identity.IdentifierActive,
			AddedAtMs: p.nowMs.Load(), ProvedAtMs: p.nowMs.Load(), ValueKeyVersion: newest,
		})
		if err == nil && !added {
			return fmt.Errorf("account %d: the address is held already", n)
		}
		return err
	})
	return version, err
}

// holders returns who is found by an address, in any form it may be kept in.
func (p *digestProject) holders(ctx context.Context, address string) ([]identity.Identifier, error) {
	forms, _, err := p.settings.Digests(ctx, address)
	if err != nil {
		return nil, err
	}
	names := make([]identity.Name, 0, len(forms))
	for _, form := range forms {
		names = append(names, identity.Name{Kind: identity.KindEmail, Value: form})
	}
	return p.names.Holders(ctx, names, false)
}

func TestANewKeyFindsWhoWasThere(t *testing.T) {
	t.Parallel()
	const alice, bob = "alice@acme.example", "bob@acme.example"
	const day = int64(24 * 60 * 60 * 1000)
	p, ctx := newDigestProject(t, 2)

	version, err := p.write(ctx, "alice", alice, 1)
	require.NoError(t, err)
	assert.EqualValues(t, 1, version)

	require.NoError(t, p.settings.NewKey(ctx, p.id))
	found, err := p.holders(ctx, alice)
	require.NoError(t, err)
	require.Len(t, found, 1, "she is found by the form under the key from before")
	assert.Equal(t, "alice", found[0].ID)
	forms, newest, err := p.settings.Digests(ctx, alice)
	require.NoError(t, err)
	require.Len(t, forms, 2)
	assert.EqualValues(t, 2, newest)
	assert.Equal(t, forms[1], found[0].Value)

	version, err = p.write(ctx, "bob", bob, 2)
	require.NoError(t, err)
	assert.EqualValues(t, 2, version)

	var refused *identity.Refusal
	require.ErrorAs(t, p.settings.NewKey(ctx, p.id), &refused)
	assert.Equal(t, refusal.AddressKeyTooSoon, refused.Reason)

	ending, err := p.settings.EndingKey(ctx)
	require.NoError(t, err)
	assert.Zero(t, ending)
	p.nowMs.Add(int64(settings.DefaultWays().Times.DigestKeyDays) * day)
	ending, err = p.settings.EndingKey(ctx)
	require.NoError(t, err)
	assert.EqualValues(t, 2, ending)

	dropped, err := p.settings.SweepAddressKeys(ctx)
	require.NoError(t, err)
	assert.Zero(t, dropped, "she is still under the key from before")
	found, err = p.holders(ctx, alice)
	require.NoError(t, err)
	require.Len(t, found, 1)

	moved, err := p.names.SetValue(ctx, "alice", forms[1], forms[0], 2)
	require.NoError(t, err)
	require.True(t, moved)
	dropped, err = p.settings.SweepAddressKeys(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, dropped)
	after, newest, err := p.settings.Digests(ctx, alice)
	require.NoError(t, err)
	assert.Equal(t, forms[:1], after)
	assert.EqualValues(t, 2, newest)
	found, err = p.holders(ctx, alice)
	require.NoError(t, err)
	require.Len(t, found, 1)
	assert.Equal(t, "alice", found[0].ID)

	p.assertNothingInClear(ctx, t)
}

// An address that a company keeps for nobody is proved by nobody, so a new key takes it along: with the key from before
// gone, somebody could be given it.
func TestANewKeyFindsWhatIsKeptForNobody(t *testing.T) {
	t.Parallel()
	const support = "support@acme.example"
	p, ctx := newDigestProject(t, 1)
	acme := identity.NewID()
	_, err := p.db.Exec(ctx, `INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'Acme', 'claimed', 1, 1)`, acme, p.id)
	require.NoError(t, err)
	forms, newest, err := p.settings.Digests(ctx, support)
	require.NoError(t, err)
	addresses := store.NewKeptAddresses(p.db)
	row := identity.KeptAddress{
		ProjectID: p.id, TenantID: acme, Value: forms[0], ValueKeyVersion: newest, Address: support, Domain: "acme.example",
		CreatedAtMs: 1, UpdatedAtMs: 1,
	}
	require.NoError(t, p.db.InTx(ctx, func(ctx context.Context) error {
		_, _, err := addresses.Keep(ctx, row, forms)
		return err
	}))

	require.NoError(t, p.settings.NewKey(ctx, p.id))
	forms, newest, err = p.settings.Digests(ctx, support)
	require.NoError(t, err)
	found, err := addresses.Find(ctx, forms[0])
	require.NoError(t, err)
	row.Value, row.ValueKeyVersion = forms[0], newest
	assert.Equal(t, &row, found, "by the newest key alone")
	_, err = p.write(ctx, "alice", support, 1)
	require.ErrorIs(t, err, store.ErrAddressKept)
}

// assertNothingInClear reads what is stored of the addresses and of the keys.
func (p *digestProject) assertNothingInClear(ctx context.Context, t *testing.T) {
	t.Helper()
	for _, n := range []int{1, 2} {
		rows, err := p.names.Of(ctx, storetest.AccountID(ctx, n))
		require.NoError(t, err)
		require.Len(t, rows, 1)
		assert.Empty(t, rows[0].Address)
		assert.NotContains(t, rows[0].Value, "@")
		assert.Len(t, rows[0].Value, 43)
	}

	row, err := p.projects.ByID(ctx, p.id)
	require.NoError(t, err)
	require.NotNil(t, row)
	var stored struct {
		Keys settings.AddressKeys `json:"address_keys"`
	}
	require.NoError(t, json.Unmarshal([]byte(row.ConfigJSON), &stored))
	key, err := p.seals.OpenRecordSecret(p.id, "address_keys:2", stored.Keys.KeyEnc)
	require.NoError(t, err)
	require.NotEmpty(t, key)
	assert.NotContains(t, row.ConfigJSON, key)
}

func TestDigestsTurnedOnUnderLoad(t *testing.T) {
	t.Parallel()
	const (
		writers   = 8
		afterward = 3 // how many each still writes once the new key is there
	)
	p, ctx := newDigestProject(t, writers)

	type written struct {
		address string
		version int32
		after   bool // it began after the new key was committed
	}
	var (
		first   sync.WaitGroup // each writer has written one address
		over    sync.WaitGroup
		changed = make(chan struct{})
		all     = make([][]written, writers)
		errs    = make([]error, writers)
	)
	first.Add(writers)
	for w := range writers {
		over.Go(func() {
			started := sync.OnceFunc(first.Done)
			defer started()
			for i, left := 0, afterward; left > 0; i++ {
				after := false
				select {
				case <-changed:
					after = true
					left--
				default:
				}
				address := fmt.Sprintf("person-%d-%d@acme.example", w, i)
				version, err := p.write(ctx, address, address, w+1)
				if err != nil {
					errs[w] = err
					return
				}
				all[w] = append(all[w], written{address, version, after})
				started()
			}
		})
	}
	first.Wait()
	err := p.settings.NewKey(ctx, p.id)
	close(changed)
	over.Wait()
	require.NoError(t, err)
	for _, err := range errs {
		require.NoError(t, err)
	}

	for _, of := range all {
		newest := int32(1)
		for _, one := range of {
			found, err := p.holders(ctx, one.address)
			require.NoError(t, err)
			require.Len(t, found, 1, "%s is found by one of its two forms", one.address)
			assert.Equal(t, one.version, found[0].ValueKeyVersion)
			assert.GreaterOrEqual(t, one.version, newest, "%s: nobody writes under the old key again", one.address)
			newest = one.version
			if one.after {
				assert.EqualValues(t, 2, one.version, "%s was written after the new key", one.address)
			}
		}
	}
}
